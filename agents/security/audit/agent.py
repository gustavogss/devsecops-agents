"""Security Audit Agent: consolida e verifica requisitos pelo Policy Engine."""

from __future__ import annotations

from collections import Counter

from core.base import BaseAgent
from core.models import (
    AgentMetadata,
    AgentResult,
    AgentStatus,
    ExecutionContext,
    Severity,
)
from core.policy_engine.engine import PolicyEngine


class SecurityAuditAgent(BaseAgent):
    metadata = AgentMetadata(
        id="security-audit",
        name="Security Audit Agent",
        group="security",
        objective="Consolidar a segurança e verificar o cumprimento dos requisitos.",
        responsibilities=[
            "Aplicar o Policy Engine sobre os achados consolidados",
            "Evidenciar agentes ignorados/falhos (cobertura da auditoria)",
        ],
        limits=["Não relaxa critérios para aprovar a entrega"],
        inputs=["context.findings", "context.results", "config.policy"],
        outputs=["Decisão do gate + resumo de auditoria"],
        tools=[],
        dependencies=["security-triage"],
    )

    def execute(self, context: ExecutionContext) -> AgentResult:
        decision = PolicyEngine(context.config.policy).evaluate(context.findings)
        statuses = Counter(r.status.value for r in context.results)
        skipped = [r.agent_id for r in context.results if r.status == AgentStatus.SKIPPED]
        findings = []
        if not decision.passed:
            findings.append(
                self.finding(
                    "Quality gate de segurança bloqueado",
                    severity=Severity.HIGH,
                    rule_id="security-gate-blocked",
                    evidence="; ".join(decision.reasons[:5]),
                    recommendation="Corrija os achados bloqueantes ou registre exceção formal.",
                )
            )
        if skipped:
            findings.append(
                self.finding(
                    f"Cobertura parcial: agentes ignorados ({', '.join(skipped)})",
                    severity=Severity.MEDIUM,
                    rule_id="security-audit-coverage",
                    evidence="Ferramentas ausentes ou integrações desabilitadas.",
                    recommendation="Habilite/instale as ferramentas para auditoria completa.",
                )
            )
        return self.success(
            f"Auditoria: gate={'APROVADO' if decision.passed else 'BLOQUEADO'} "
            f"policy={decision.policy_name} status={dict(statuses)}",
            findings=findings,
            metrics={
                "gate_passed": float(decision.passed),
                "blocking_findings": float(len(decision.blocking_finding_ids)),
            },
            metadata={"gate": decision.model_dump(mode="json")},
        )
