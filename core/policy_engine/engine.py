"""Policy Engine determinístico.

A IA recomenda classificações; quem aprova ou bloqueia é esta regra
determinística, versionada e auditável. Nenhum agente pode alterar os
critérios em tempo de execução.
"""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime

from core.models import (
    Classification,
    ExceptionRecord,
    Finding,
    GateDecision,
    PolicyConfig,
    Severity,
)


class PolicyEngine:
    """Avalia achados contra uma policy e produz a decisão do gate."""

    def __init__(self, policy: PolicyConfig | None = None):
        self.policy = policy or PolicyConfig()

    def evaluate(
        self,
        findings: list[Finding],
        *,
        exceptions: list[ExceptionRecord] | None = None,
        now: datetime | None = None,
    ) -> GateDecision:
        now = now or datetime.now(UTC)
        valid_exceptions = {
            exc.finding_fingerprint for exc in (exceptions or []) if exc.is_valid(now)
        }
        blocking: list[str] = []
        reasons: list[str] = []
        block_severities = {s.value for s in self.policy.block_severities}
        block_classes = {c.value for c in self.policy.block_classifications}

        for finding in findings:
            label = f"{finding.id} ({finding.severity.value}/{finding.classification.value})"
            if finding.classification == Classification.DUPLICATE:
                if not finding.duplicate_of:
                    blocking.append(finding.id)
                    reasons.append(f"{label}: DUPLICATE sem duplicate_of")
                continue
            if finding.classification == Classification.FIXED:
                continue
            if finding.classification == Classification.FALSE_POSITIVE:
                if self.policy.require_false_positive_justification and len(
                    finding.justification.strip()
                ) < 10:
                    blocking.append(finding.id)
                    reasons.append(f"{label}: FALSE_POSITIVE sem justificativa técnica")
                continue
            if finding.classification == Classification.ACCEPTED_RISK:
                if self.policy.accepted_risk_requires_approval and (
                    finding.fingerprint not in valid_exceptions
                ):
                    blocking.append(finding.id)
                    reasons.append(
                        f"{label}: ACCEPTED_RISK sem exceção formal aprovada e vigente"
                    )
                continue
            # CONFIRMED / NEEDS_REVIEW
            if (
                finding.severity.value in block_severities
                and finding.classification.value in block_classes
            ):
                blocking.append(finding.id)
                reasons.append(f"{label}: severidade bloqueante pela policy")
            elif self.policy.max_cvss is not None and (finding.cvss or 0) > self.policy.max_cvss:
                blocking.append(finding.id)
                reasons.append(f"{label}: CVSS acima do máximo permitido")

        counts_sev = Counter(f.severity.value for f in findings)
        for severity_name, limit in self.policy.max_findings_by_severity.items():
            if counts_sev.get(severity_name, 0) > limit:
                reasons.append(
                    f"Limite excedido para {severity_name}: "
                    f"{counts_sev[severity_name]} > {limit}"
                )
                blocking.extend(
                    f.id for f in findings if f.severity.value == severity_name
                )

        # Crítico/alto confirmado ou em revisão nunca é liberado por exceção
        # implícita: exige resolução ou exceção formal (acima).
        return GateDecision(
            passed=not blocking,
            policy_name=self.policy.name,
            blocking_finding_ids=sorted(set(blocking)),
            reasons=reasons,
            counts_by_severity=dict(counts_sev),
            counts_by_classification=dict(
                Counter(f.classification.value for f in findings)
            ),
        )

    @staticmethod
    def severity_at_least(finding: Finding, minimum: Severity) -> bool:
        return finding.severity.rank >= minimum.rank
