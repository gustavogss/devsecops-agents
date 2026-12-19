"""Distributed Tracing Agent: OpenTelemetry/Jaeger."""

from __future__ import annotations

from core.base import BaseAgent
from core.models import AgentMetadata, AgentResult, ExecutionContext, Severity
from integrations.base import IntegrationError, ToolUnavailable
from integrations.jaeger.adapter import JaegerClient


class TracingAgent(BaseAgent):
    metadata = AgentMetadata(
        id="tracing",
        name="Distributed Tracing Agent",
        group="observability",
        objective="Analisar rastreamentos distribuídos (erros e latência).",
        responsibilities=[
            "Listar serviços e traces no Jaeger",
            "Detectar spans com erro e traces lentos",
        ],
        limits=["Somente leitura do backend de traces"],
        inputs=["config.observability.jaeger_url", "options.service"],
        outputs=["Métricas de traces + Finding[]"],
        tools=["jaeger", "opentelemetry"],
        dependencies=[],
    )

    def execute(self, context: ExecutionContext) -> AgentResult:
        obs = context.config.observability
        endpoint = obs.jaeger_url or context.config.integration("jaeger").endpoint
        if not endpoint:
            return self.skipped("Tracing: Jaeger não configurado (observability.jaeger_url)")
        options = context.config.integration("jaeger").options
        slow_threshold = float(options.get("slow_trace_seconds", 2.0))
        try:
            client = JaegerClient(context.config.integration("jaeger"), endpoint)
            services = client.services()
            service = str(options.get("service") or (services[0] if services else ""))
            if not service:
                return self.partial("Tracing: nenhum serviço com traces no Jaeger")
            traces = client.traces(service, limit=int(options.get("limit", 50)))
        except ToolUnavailable as exc:
            return self.skipped(f"Tracing: {exc}")
        except IntegrationError as exc:
            return self.partial("Tracing: falha ao consultar o Jaeger", error=str(exc))
        error_traces = [t for t in traces if t["error_spans"] > 0]
        slow_traces = [t for t in traces if t["duration_seconds"] > slow_threshold]
        findings = []
        if error_traces:
            findings.append(
                self.finding(
                    f"Traces com spans de erro em {service}",
                    severity=Severity.HIGH, tool="jaeger", rule_id="tracing-error-spans",
                    evidence=f"{len(error_traces)}/{len(traces)} traces com erro",
                    recommendation="Correlacione os traces de erro com logs e métricas.",
                )
            )
        if slow_traces:
            findings.append(
                self.finding(
                    f"Traces lentos em {service} (> {slow_threshold}s)",
                    severity=Severity.MEDIUM, tool="jaeger", rule_id="tracing-slow",
                    evidence=f"{len(slow_traces)}/{len(traces)} traces lentos",
                    recommendation="Identifique o span dominante e otimize o gargalo.",
                )
            )
        avg_duration = (
            sum(t["duration_seconds"] for t in traces) / len(traces) if traces else 0.0
        )
        return self.success(
            f"Tracing: serviço={service} traces={len(traces)} "
            f"erros={len(error_traces)} lentos={len(slow_traces)}",
            findings=findings,
            metrics={
                "traces": float(len(traces)),
                "error_traces": float(len(error_traces)),
                "slow_traces": float(len(slow_traces)),
                "avg_trace_seconds": avg_duration,
                "services": float(len(services)),
            },
        )
