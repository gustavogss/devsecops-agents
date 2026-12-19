"""Triage Agent: normalização, deduplicação e classificação fundamentada.

A classificação é uma recomendação baseada em evidências. Críticos/altos
nunca são descartados automaticamente; falso positivo exige justificativa
e a decisão final de bloqueio é do Policy Engine determinístico.
"""

from __future__ import annotations

from collections import Counter

from core.base import BaseAgent
from core.models import (
    AgentMetadata,
    AgentResult,
    Classification,
    ExecutionContext,
    Finding,
    Severity,
)

_FIXTURE_HINTS = ("tests/", "test_", "fixtures/", "examples/", "example", "sample")


def triage_findings(findings: list[Finding]) -> list[Finding]:
    """Classifica achados de forma determinística e auditável."""
    seen: dict[str, Finding] = {}
    triaged: list[Finding] = []
    for original in findings:
        finding = original.model_copy(deep=True)
        first = seen.get(finding.fingerprint)
        if first is not None and first.id != finding.id:
            finding.classification = Classification.DUPLICATE
            finding.duplicate_of = first.id
            finding.justification = (
                f"Mesmo fingerprint de {first.id} (ferramenta/regra/local idênticos)."
            )
            triaged.append(finding)
            continue
        seen[finding.fingerprint] = finding

        path = (finding.file_path or "").lower()
        is_fixture = any(hint in path for hint in _FIXTURE_HINTS)
        if finding.classification in (
            Classification.FIXED,
            Classification.ACCEPTED_RISK,
            Classification.FALSE_POSITIVE,
        ):
            # Classificações formais anteriores são preservadas; o Policy
            # Engine valida justificativa/aprovação.
            triaged.append(finding)
            continue
        if is_fixture and finding.severity.rank <= Severity.MEDIUM.rank:
            finding.classification = Classification.FALSE_POSITIVE
            finding.justification = (
                "Achado em fixture/exemplo sintético, sem código de produção "
                f"afetado ({finding.file_path})."
            )
        elif is_fixture:
            # Alto/crítico em fixture: revisão humana obrigatória.
            finding.classification = Classification.NEEDS_REVIEW
            finding.justification = (
                "Severidade alta/crítica mesmo em fixture: requer revisão humana "
                "antes de qualquer descarte."
            )
        elif finding.evidence or finding.cve or finding.cwe:
            finding.classification = Classification.CONFIRMED
            finding.justification = "Evidência técnica presente no relatório da ferramenta."
        else:
            finding.classification = Classification.NEEDS_REVIEW
            finding.justification = "Evidência insuficiente para confirmar ou descartar."
        triaged.append(finding)
    return triaged


class TriageAgent(BaseAgent):
    metadata = AgentMetadata(
        id="security-triage",
        name="Security Findings Triage Agent",
        group="security",
        objective="Normalizar, deduplicar e classificar achados com evidências.",
        responsibilities=[
            "Deduplicar por fingerprint",
            "Recomendar classificação fundamentada",
            "Manter críticos/altos bloqueados até resolução/aprovação formal",
        ],
        limits=[
            "Não descarta falso positivo sem justificativa",
            "Não altera critérios do Policy Engine",
        ],
        inputs=["context.findings"],
        outputs=["Finding[] classificados"],
        tools=[],
        dependencies=["sast", "sca", "secrets", "container", "iac", "dast", "api-security"],
    )

    def execute(self, context: ExecutionContext) -> AgentResult:
        if not context.findings:
            return self.skipped("Triagem: nenhum achado coletado nesta execução")
        triaged = triage_findings(context.findings)
        # Substitui os achados do contexto pelos classificados.
        context.findings = triaged
        counts = Counter(f.classification.value for f in triaged)
        return self.success(
            f"Triagem concluída: {len(triaged)} achados, classificações={dict(counts)}",
            findings=[],
            metrics={f"classification_{k.lower()}": float(v) for k, v in counts.items()},
        )
