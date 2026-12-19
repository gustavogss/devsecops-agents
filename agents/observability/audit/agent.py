"""Observability Audit Agent: instrumentação, métricas, logs, traces, alertas."""

from __future__ import annotations

from core.base import BaseAgent
from core.models import AgentMetadata, AgentResult, ExecutionContext, Severity
from integrations.base import IntegrationError
from integrations.grafana.adapter import GrafanaClient
from integrations.opentelemetry.adapter import audit_instrumentation


class ObservabilityAuditAgent(BaseAgent):
    metadata = AgentMetadata(
        id="observability-audit",
        name="Observability Audit Agent",
        group="observability",
        objective="Avaliar se a aplicação possui observabilidade adequada.",
        responsibilities=[
            "Auditar instrumentação OpenTelemetry no código",
            "Conferir endpoints de métricas/logs/traces/alertas e Grafana",
        ],
        limits=["Auditoria estática + saúde dos endpoints configurados"],
        inputs=["target_path", "config.observability"],
        outputs=["Finding[] de cobertura de observabilidade"],
        tools=["opentelemetry-audit", "grafana"],
        dependencies=[],
    )

    def execute(self, context: ExecutionContext) -> AgentResult:
        obs = context.config.observability
        findings = []
        otel = audit_instrumentation(context.target_path, agent=self.id)
        findings.extend(otel.findings)
        coverage = {
            "prometheus": bool(obs.prometheus_url),
            "loki": bool(obs.loki_url),
            "jaeger": bool(obs.jaeger_url),
            "alertmanager": bool(obs.alertmanager_url),
            "grafana": bool(obs.grafana_url),
            "health_urls": bool(obs.health_urls),
        }
        labels = {
            "prometheus": "Métricas (Prometheus) não configuradas",
            "loki": "Logs centralizados (Loki) não configurados",
            "jaeger": "Tracing distribuído (Jaeger/OTel) não configurado",
            "alertmanager": "Alertas (Alertmanager) não configurados",
            "grafana": "Dashboards (Grafana) não configurados",
            "health_urls": "Health checks não configurados",
        }
        for key, present in coverage.items():
            if not present:
                findings.append(
                    self.finding(
                        labels[key],
                        severity=Severity.MEDIUM, tool="observability-audit",
                        rule_id=f"obs-missing-{key}",
                        recommendation=f"Configure observability.{key} e valide a coleta.",
                    )
                )
        metrics = {f"coverage_{k}": float(v) for k, v in coverage.items()}
        metrics.update(otel.metrics)
        if obs.grafana_url:
            try:
                client = GrafanaClient(
                    context.config.integration("grafana"), obs.grafana_url
                )
                health = client.health()
                dashboards = client.dashboards()
                metrics["grafana_dashboards"] = float(len(dashboards))
                if health.get("database") not in ("ok", None):
                    findings.append(
                        self.finding(
                            "Grafana com banco de dados degradado",
                            severity=Severity.HIGH, tool="grafana",
                            rule_id="grafana-db-degraded",
                            evidence=str(health)[:300],
                            recommendation="Investigue o banco do Grafana.",
                        )
                    )
                if not dashboards:
                    findings.append(
                        self.finding(
                            "Grafana sem dashboards provisionados",
                            severity=Severity.LOW, tool="grafana",
                            rule_id="grafana-no-dashboards",
                            recommendation="Provisione dashboards como código.",
                        )
                    )
            except IntegrationError as exc:
                return self.partial(
                    "Observability Audit: falha ao consultar o Grafana",
                    findings=findings, metrics=metrics, error=str(exc),
                )
        covered = sum(coverage.values())
        return self.success(
            f"Observability Audit: cobertura {covered}/{len(coverage)}, "
            f"{len(findings)} lacunas",
            findings=findings,
            metrics=metrics,
        )
