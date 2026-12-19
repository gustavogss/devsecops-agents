"""Incident Analysis Agent: correlação de métricas, logs, traces e achados."""

from __future__ import annotations

from collections import Counter

from core.base import BaseAgent
from core.models import AgentMetadata, AgentResult, ExecutionContext, Severity

_SIGNAL_AGENTS = {
    "metrics": "métricas",
    "logs": "logs",
    "tracing": "traces",
    "availability": "disponibilidade",
    "alerting": "alertas",
    "performance": "performance",
}


class IncidentAnalysisAgent(BaseAgent):
    metadata = AgentMetadata(
        id="incident-analysis",
        name="Incident Analysis Agent",
        group="observability",
        objective="Correlacionar sinais para apoiar a investigação de incidentes.",
        responsibilities=[
            "Agrupar achados altos/críticos por fonte de sinal",
            "Declarar incidente provável quando há correlação multi-sinal",
        ],
        limits=["Apoio à investigação; não declara incidente oficialmente"],
        inputs=["context.findings", "context.results"],
        outputs=["Resumo de correlação + Finding de incidente"],
        tools=[],
        dependencies=["metrics", "logs", "tracing", "availability", "alerting"],
    )

    def execute(self, context: ExecutionContext) -> AgentResult:
        severe = [
            f for f in context.findings if f.severity.rank >= Severity.HIGH.rank
        ]
        if not severe:
            return self.success(
                "Incident Analysis: nenhum sinal alto/crítico correlacionado",
                metrics={"severe_signals": 0.0},
            )
        by_agent = Counter(f.agent for f in severe)
        signal_sources = [a for a in by_agent if a in _SIGNAL_AGENTS]
        findings = []
        if len(signal_sources) >= 2:
            findings.append(
                self.finding(
                    "Incidente provável: correlação multi-sinal detectada",
                    severity=Severity.CRITICAL, tool="incident-correlation",
                    rule_id="incident-multi-signal",
                    evidence=(
                        "Fontes correlacionadas: "
                        + ", ".join(
                            f"{_SIGNAL_AGENTS[a]} ({by_agent[a]})" for a in signal_sources
                        )
                    ),
                    recommendation=(
                        "Abra incidente, congele deploys e siga o runbook; "
                        "correlacione por trace_id e janela de tempo."
                    ),
                )
            )
        return self.success(
            f"Incident Analysis: {len(severe)} sinais altos/críticos em "
            f"{dict(by_agent)}",
            findings=findings,
            metrics={
                "severe_signals": float(len(severe)),
                "signal_sources": float(len(signal_sources)),
            },
        )
