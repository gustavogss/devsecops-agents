"""Orchestrator: coordena agentes, ordem de execução e consolidação."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from core.agent_manager.manager import AgentManager
from core.execution_engine.engine import ExecutionEngine
from core.logging_utils import get_logger
from core.models import AgentResult, ExecutionContext

logger = get_logger(__name__)

# Ordem determinística: coleta primeiro, triagem/auditoria por último.
SECURITY_ORDER = [
    "sast", "sca", "secrets", "container", "iac", "api-security", "dast",
    "security-triage", "remediation", "compliance", "security-audit",
]
OBSERVABILITY_ORDER = [
    "metrics", "logs", "tracing", "performance", "availability", "alerting",
    "observability-audit", "incident-analysis", "observability-reporting",
]
COLLECTORS = {
    "sast", "sca", "secrets", "container", "iac", "api-security", "dast",
    "metrics", "logs", "tracing", "performance", "availability", "alerting",
}


class Orchestrator:
    """Coordena a execução de agentes individuais, grupos e pipeline completo."""

    def __init__(
        self,
        manager: AgentManager | None = None,
        engine: ExecutionEngine | None = None,
    ):
        self.manager = manager or AgentManager().discover()
        self.engine = engine or ExecutionEngine()

    def _enabled(self, agent_id: str, context: ExecutionContext) -> bool:
        return self.manager.is_enabled(agent_id) and context.config.is_agent_enabled(agent_id)

    def run_agent(self, agent_id: str, context: ExecutionContext) -> AgentResult:
        agent = self.manager.get(agent_id)
        if not self._enabled(agent_id, context):
            from core.models import AgentStatus

            result = AgentResult(
                agent_id=agent_id,
                status=AgentStatus.SKIPPED,
                summary="Agente desabilitado na configuração",
            )
            context.add_result(result)
            return result
        return self.engine.run_agent(agent, context)

    def run_group(
        self, group: str, context: ExecutionContext, *, parallel: bool = False
    ) -> list[AgentResult]:
        order = SECURITY_ORDER if group == "security" else OBSERVABILITY_ORDER
        collectors = [a for a in order if a in COLLECTORS]
        finishers = [a for a in order if a not in COLLECTORS]
        results: list[AgentResult] = []
        if parallel and collectors:
            # Coletores são independentes; cada um usa seu próprio contexto
            # filho e os achados são consolidados ao final (sem corrida).
            def _run(agent_id: str) -> AgentResult:
                child = context.model_copy(deep=True)
                return self.run_agent(agent_id, child)

            with ThreadPoolExecutor(max_workers=min(4, len(collectors))) as pool:
                for result in pool.map(_run, collectors):
                    if result not in context.results:
                        context.add_result(result)
                    results.append(result)
        else:
            for agent_id in collectors:
                results.append(self.run_agent(agent_id, context))
        for agent_id in finishers:
            results.append(self.run_agent(agent_id, context))
        return results

    def run_pipeline(
        self, context: ExecutionContext, *, parallel: bool = False
    ) -> list[AgentResult]:
        """Pipeline completo: segurança seguida de observabilidade."""
        results = self.run_group("security", context, parallel=parallel)
        results += self.run_group("observability", context, parallel=parallel)
        return results
