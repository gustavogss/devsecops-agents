"""Alerting Agent: Alertmanager + análise de regras de alerta versionadas."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from core.base import BaseAgent
from core.models import AgentMetadata, AgentResult, ExecutionContext, Severity
from integrations.alertmanager.adapter import AlertmanagerClient
from integrations.base import IntegrationError, ToolUnavailable


def analyze_alert_rules(documents: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Detecta regras sem severidade/runbook e nomes duplicados."""
    problems: list[dict[str, str]] = []
    seen: set[str] = set()
    for document in documents:
        for group in document.get("groups", []) or []:
            for rule in group.get("rules", []) or []:
                name = rule.get("alert")
                if not name:
                    continue
                if name in seen:
                    problems.append({"rule": name, "problem": "nome de alerta duplicado"})
                seen.add(name)
                labels = rule.get("labels", {}) or {}
                annotations = rule.get("annotations", {}) or {}
                if "severity" not in labels:
                    problems.append({"rule": name, "problem": "sem label severity"})
                if not (annotations.get("runbook_url") or annotations.get("runbook")):
                    problems.append({"rule": name, "problem": "sem runbook nas annotations"})
                if not rule.get("for"):
                    problems.append({"rule": name, "problem": "sem duração 'for' (ruído)"})
    return problems


def load_rule_documents(target: Path) -> list[dict[str, Any]]:
    documents: list[dict[str, Any]] = []
    patterns = ("*alert*.yml", "*alert*.yaml", "*rules*.yml", "*rules*.yaml")
    candidates: list[Path] = []
    for pattern in patterns:
        candidates.extend(target.rglob(pattern))
    for path in sorted(set(candidates))[:30]:
        if ".git" in path.parts or ".github" in path.parts:
            continue
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8", errors="ignore"))
        except yaml.YAMLError:
            continue
        if isinstance(data, dict) and data.get("groups"):
            documents.append(data)
    return documents


class AlertingAgent(BaseAgent):
    metadata = AgentMetadata(
        id="alerting",
        name="Alerting Agent",
        group="observability",
        objective="Avaliar regras de alerta, limiares e cobertura de monitoramento.",
        responsibilities=[
            "Listar alertas ativos no Alertmanager",
            "Auditar regras versionadas (severidade, runbook, duplicidades)",
        ],
        limits=["Não cria nem silencia alertas"],
        inputs=["config.observability.alertmanager_url", "target_path (regras YAML)"],
        outputs=["Finding[] de alertas"],
        tools=["alertmanager"],
        dependencies=[],
    )

    def execute(self, context: ExecutionContext) -> AgentResult:
        obs = context.config.observability
        endpoint = obs.alertmanager_url or context.config.integration("alertmanager").endpoint
        findings = []
        metrics: dict[str, float] = {}
        did_something = False
        if endpoint:
            try:
                alerts = AlertmanagerClient(
                    context.config.integration("alertmanager"), endpoint
                ).alerts()
                did_something = True
                metrics["active_alerts"] = float(len(alerts))
                for alert in alerts:
                    if alert["severity"] in ("critical", "page"):
                        findings.append(
                            self.finding(
                                f"Alerta crítico ativo: {alert['name']}",
                                severity=Severity.CRITICAL, tool="alertmanager",
                                rule_id="alerting-critical-active",
                                evidence=alert["summary"][:300],
                                recommendation="Siga o runbook do alerta imediatamente.",
                            )
                        )
            except (ToolUnavailable, IntegrationError) as exc:
                return self.partial(
                    "Alerting: falha ao consultar o Alertmanager", error=str(exc)
                )
        documents = load_rule_documents(context.target_path)
        if documents:
            did_something = True
            problems = analyze_alert_rules(documents)
            metrics["alert_rule_problems"] = float(len(problems))
            for problem in problems:
                findings.append(
                    self.finding(
                        f"Regra de alerta {problem['rule']}: {problem['problem']}",
                        severity=Severity.MEDIUM, tool="alert-rules",
                        rule_id="alerting-rule-quality",
                        recommendation="Padronize severity, runbook e duração 'for'.",
                    )
                )
        if not did_something:
            return self.skipped(
                "Alerting: Alertmanager não configurado e nenhuma regra YAML encontrada"
            )
        return self.success(
            f"Alerting: métricas={metrics}, achados={len(findings)}",
            findings=findings,
            metrics=metrics,
        )
