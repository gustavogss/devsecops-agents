"""Metrics Agent: Prometheus (CPU, memória, latência, erros, disponibilidade)."""

from __future__ import annotations

from core.base import BaseAgent
from core.models import AgentMetadata, AgentResult, ExecutionContext, Severity
from integrations.base import IntegrationError, ToolUnavailable
from integrations.prometheus.adapter import PrometheusClient

_DEFAULT_QUERIES = {
    "cpu_ratio": (
        '1 - avg(rate(node_cpu_seconds_total{mode="idle"}[5m]))'
    ),
    "memory_ratio": (
        "1 - (node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)"
    ),
    "latency_p95_seconds": (
        "histogram_quantile(0.95, sum(rate(http_request_duration_seconds_bucket[5m])) "
        "by (le))"
    ),
    "error_rate": (
        'sum(rate(http_requests_total{status=~"5.."}[5m])) '
        "/ clamp_min(sum(rate(http_requests_total[5m])), 1)"
    ),
}


class MetricsAgent(BaseAgent):
    metadata = AgentMetadata(
        id="metrics",
        name="Metrics Agent",
        group="observability",
        objective="Analisar métricas do Prometheus e limiares operacionais.",
        responsibilities=[
            "Coletar CPU, memória, latência p95, taxa de erros e disponibilidade",
            "Gerar achados quando limiares são excedidos",
        ],
        limits=["Somente leitura; consultas PromQL configuráveis"],
        inputs=["config.observability.prometheus_url"],
        outputs=["Métricas + Finding[] de limiar"],
        tools=["prometheus"],
        dependencies=[],
    )

    def execute(self, context: ExecutionContext) -> AgentResult:
        obs = context.config.observability
        endpoint = obs.prometheus_url or context.config.integration("prometheus").endpoint
        if not endpoint:
            return self.skipped(
                "Metrics: Prometheus não configurado (observability.prometheus_url)"
            )
        client = PrometheusClient(context.config.integration("prometheus"), endpoint)
        options = context.config.integration("prometheus").options
        queries = dict(_DEFAULT_QUERIES)
        for key, value in (options.get("queries") or {}).items():
            if key in queries:
                queries[key] = str(value)
        metrics: dict[str, float] = {}
        findings = []
        try:
            up_ratio = client.targets_up_ratio()
            if up_ratio is not None:
                metrics["targets_up_ratio"] = up_ratio
                if up_ratio < 1.0:
                    findings.append(
                        self.finding(
                            "Alvos do Prometheus indisponíveis",
                            severity=Severity.HIGH, tool="prometheus",
                            rule_id="metrics-targets-down",
                            evidence=f"targets_up_ratio={up_ratio:.2f}",
                            recommendation="Investigue os exporters/serviços fora do ar.",
                        )
                    )
            for name, promql in queries.items():
                value = client.scalar(promql)
                if value is not None:
                    metrics[name] = value
        except ToolUnavailable as exc:
            return self.skipped(f"Metrics: {exc}")
        except IntegrationError as exc:
            return self.partial("Metrics: falha ao consultar o Prometheus", error=str(exc))

        thresholds = {
            "cpu_ratio": (obs.cpu_threshold, "CPU acima do limiar"),
            "memory_ratio": (obs.memory_threshold, "Memória acima do limiar"),
            "latency_p95_seconds": (
                obs.latency_p95_threshold_seconds, "Latência p95 acima do limiar"
            ),
            "error_rate": (obs.error_rate_threshold, "Taxa de erros acima do limiar"),
        }
        for name, (limit, title) in thresholds.items():
            value = metrics.get(name)
            if value is not None and value > limit:
                findings.append(
                    self.finding(
                        title,
                        severity=Severity.HIGH if value > limit * 1.5 else Severity.MEDIUM,
                        tool="prometheus",
                        rule_id=f"metrics-{name}",
                        evidence=f"{name}={value:.4f} limiar={limit}",
                        recommendation="Investigue causa raiz e considere escalar/otimizar.",
                    )
                )
        if not metrics:
            return self.partial(
                "Metrics: Prometheus respondeu sem séries para as consultas padrão",
                findings=findings,
            )
        return self.success(
            f"Metrics: {len(metrics)} métricas coletadas, {len(findings)} limiares excedidos",
            findings=findings,
            metrics=metrics,
        )
