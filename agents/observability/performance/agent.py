"""Performance Agent: latência/recursos via Prometheus ou sondagem HTTP."""

from __future__ import annotations

from agents.common import http_probe
from core.base import BaseAgent
from core.models import AgentMetadata, AgentResult, ExecutionContext, Severity
from integrations.base import IntegrationError
from integrations.prometheus.adapter import PrometheusClient


class PerformanceAgent(BaseAgent):
    metadata = AgentMetadata(
        id="performance",
        name="Performance Agent",
        group="observability",
        objective="Avaliar desempenho, latência e gargalos.",
        responsibilities=[
            "Medir latência p95 e consumo de recursos",
            "Sondar endpoints de saúde quando não há Prometheus",
        ],
        limits=["Sondagem leve (poucas requisições), sem teste de carga"],
        inputs=["config.observability"],
        outputs=["Métricas de performance + Finding[]"],
        tools=["prometheus", "http-probe"],
        dependencies=[],
    )

    def execute(self, context: ExecutionContext) -> AgentResult:
        obs = context.config.observability
        findings = []
        metrics: dict[str, float] = {}
        endpoint = obs.prometheus_url or context.config.integration("prometheus").endpoint
        if endpoint:
            try:
                client = PrometheusClient(
                    context.config.integration("prometheus"), endpoint
                )
                p95 = client.scalar(
                    "histogram_quantile(0.95, "
                    "sum(rate(http_request_duration_seconds_bucket[5m])) by (le))"
                )
                if p95 is not None:
                    metrics["latency_p95_seconds"] = p95
            except IntegrationError as exc:
                return self.partial(
                    "Performance: falha ao consultar o Prometheus", error=str(exc)
                )
        if not metrics and obs.health_urls:
            latencies = []
            for url in obs.health_urls:
                for _ in range(3):
                    status, latency, _error = http_probe(url)
                    if status:
                        latencies.append(latency)
            if latencies:
                latencies.sort()
                index = min(len(latencies) - 1, int(len(latencies) * 0.95))
                metrics["probe_p95_seconds"] = latencies[index]
                metrics["probe_avg_seconds"] = sum(latencies) / len(latencies)
        if not metrics:
            return self.skipped(
                "Performance: sem Prometheus nem health_urls configurados"
            )
        p95_value = metrics.get("latency_p95_seconds", metrics.get("probe_p95_seconds", 0.0))
        if p95_value > obs.latency_p95_threshold_seconds:
            findings.append(
                self.finding(
                    "Latência p95 acima do limiar de performance",
                    severity=Severity.MEDIUM, tool="performance",
                    rule_id="performance-p95",
                    evidence=f"p95={p95_value:.3f}s limiar={obs.latency_p95_threshold_seconds}s",
                    recommendation="Profile do caminho quente e revisão de consultas/IO.",
                )
            )
        return self.success(
            f"Performance: métricas={ {k: round(v, 4) for k, v in metrics.items()} }",
            findings=findings,
            metrics=metrics,
        )
