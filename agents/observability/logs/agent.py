"""Logs Analysis Agent: Loki, padrões de erro e anomalias."""

from __future__ import annotations

from collections import Counter

from core.base import BaseAgent
from core.models import AgentMetadata, AgentResult, ExecutionContext, Severity
from core.security import sanitize_text
from integrations.base import IntegrationError, ToolUnavailable
from integrations.loki.adapter import LokiClient, count_error_lines


class LogsAgent(BaseAgent):
    metadata = AgentMetadata(
        id="logs",
        name="Logs Analysis Agent",
        group="observability",
        objective="Analisar logs e identificar padrões de erro/anomalias.",
        responsibilities=[
            "Consultar o Loki via LogQL",
            "Quantificar erros e evidenciar amostras sanitizadas",
        ],
        limits=["Amostras sempre sanitizadas (sem segredos/PII)"],
        inputs=["config.observability.loki_url", "options.logql"],
        outputs=["Métricas de log + Finding[]"],
        tools=["loki"],
        dependencies=[],
    )

    def execute(self, context: ExecutionContext) -> AgentResult:
        obs = context.config.observability
        endpoint = obs.loki_url or context.config.integration("loki").endpoint
        if not endpoint:
            return self.skipped("Logs: Loki não configurado (observability.loki_url)")
        options = context.config.integration("loki").options
        logql = str(options.get("logql", '{job=~".+"}'))
        limit = int(options.get("limit", 500))
        error_threshold = float(options.get("error_ratio_threshold", 0.2))
        try:
            entries = LokiClient(
                context.config.integration("loki"), endpoint
            ).query_range(logql, limit=limit)
        except ToolUnavailable as exc:
            return self.skipped(f"Logs: {exc}")
        except IntegrationError as exc:
            return self.partial("Logs: falha ao consultar o Loki", error=str(exc))
        errors = count_error_lines(entries)
        ratio = errors / len(entries) if entries else 0.0
        findings = []
        if entries and ratio > error_threshold:
            sample = next(
                (e["line"] for e in entries if "error" in e["line"].lower()), ""
            )
            findings.append(
                self.finding(
                    "Proporção elevada de logs de erro",
                    severity=Severity.HIGH if ratio > 0.5 else Severity.MEDIUM,
                    tool="loki",
                    rule_id="logs-error-ratio",
                    evidence=sanitize_text(sample, max_length=300),
                    recommendation="Investigue os serviços com maior volume de erros.",
                )
            )
        by_job = Counter(
            e["labels"].get("job") or e["labels"].get("app") or "?" for e in entries
        )
        return self.success(
            f"Logs: {len(entries)} linhas, {errors} de erro ({ratio:.1%}), "
            f"serviços={dict(by_job.most_common(5))}",
            findings=findings,
            metrics={
                "log_lines": float(len(entries)),
                "log_error_lines": float(errors),
                "log_error_ratio": ratio,
            },
        )
