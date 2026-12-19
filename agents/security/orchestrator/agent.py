"""Security Orchestrator Agent: coordena os agentes de segurança."""

from __future__ import annotations

from collections import Counter

from core.base import BaseAgent
from core.models import AgentMetadata, AgentResult, ExecutionContext


class SecurityOrchestratorAgent(BaseAgent):
    metadata = AgentMetadata(
        id="security-orchestrator",
        name="Security Orchestrator Agent",
        group="security",
        objective="Coordenar os agentes de segurança e consolidar os resultados.",
        responsibilities=[
            "Distribuir tarefas entre os agentes de segurança",
            "Acompanhar execuções e consolidar achados",
            "Garantir a ordem coleta → triagem → auditoria",
        ],
        limits=["Não executa scans diretamente", "Não altera critérios do gate"],
        inputs=["ExecutionContext", "AppConfig"],
        outputs=["AgentResult consolidado"],
        tools=[],
        dependencies=["sast", "sca", "secrets", "container", "iac", "dast",
                      "api-security", "security-triage", "remediation",
                      "security-audit", "compliance"],
    )

    def execute(self, context: ExecutionContext) -> AgentResult:
        from core.orchestrator.orchestrator import Orchestrator

        results = Orchestrator().run_group("security", context)
        statuses = Counter(r.status.value for r in results)
        findings = [f for r in results for f in r.findings]
        return self.success(
            f"Segurança consolidada: {len(results)} agentes, status={dict(statuses)}, "
            f"achados={len(findings)}",
            findings=[],
            metrics={"agents_run": float(len(results)), "findings": float(len(findings))},
        )
