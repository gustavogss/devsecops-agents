"""Observability Orchestrator Agent."""

from __future__ import annotations

from collections import Counter

from core.base import BaseAgent
from core.models import AgentMetadata, AgentResult, ExecutionContext


class ObservabilityOrchestratorAgent(BaseAgent):
    metadata = AgentMetadata(
        id="observability-orchestrator",
        name="Observability Orchestrator Agent",
        group="observability",
        objective="Coordenar as verificações de observabilidade e consolidar resultados.",
        responsibilities=[
            "Executar agentes de métricas, logs, traces e disponibilidade",
            "Consolidar o panorama de observabilidade",
        ],
        limits=["Somente leitura das fontes de telemetria"],
        inputs=["ExecutionContext", "config.observability"],
        outputs=["AgentResult consolidado"],
        tools=[],
        dependencies=["metrics", "logs", "tracing", "performance", "availability",
                      "alerting", "observability-audit", "incident-analysis",
                      "observability-reporting"],
    )

    def execute(self, context: ExecutionContext) -> AgentResult:
        from core.orchestrator.orchestrator import Orchestrator

        results = Orchestrator().run_group("observability", context)
        statuses = Counter(r.status.value for r in results)
        return self.success(
            f"Observabilidade consolidada: {len(results)} agentes, status={dict(statuses)}",
            metrics={"agents_run": float(len(results))},
        )
