"""Remediation Agent: recomenda correções; nunca altera código sem autorização."""

from __future__ import annotations

from core.base import BaseAgent
from core.models import AgentMetadata, AgentResult, Classification, ExecutionContext

_CWE_GUIDANCE = {
    "CWE-79": "Escape/sanitize a saída e use framework com autoescape (XSS).",
    "CWE-89": "Use consultas parametrizadas/prepared statements (SQL Injection).",
    "CWE-78": "Evite shell; use APIs com argumentos em lista e allowlist.",
    "CWE-22": "Valide e normalize caminhos dentro do diretório permitido.",
    "CWE-798": "Remova a credencial do código, rotacione e use cofre/CI secret.",
    "CWE-327": "Substitua algoritmos fracos por padrões atuais (AES-GCM, Argon2/bcrypt).",
    "CWE-502": "Não desserialize dados não confiáveis; use formatos com schema.",
    "CWE-918": "Valide URLs de saída com allowlist (SSRF).",
    "CWE-862": "Exija autenticação e autorização em toda operação sensível.",
    "CWE-863": "Verifique autorização por objeto/recurso (IDOR/BOLA).",
}


def recommendation_for(finding) -> str:
    if finding.recommendation:
        return finding.recommendation
    if finding.cwe and finding.cwe in _CWE_GUIDANCE:
        return _CWE_GUIDANCE[finding.cwe]
    if finding.cve:
        return "Atualize o componente afetado para a versão corrigida e reexecute o SCA."
    return "Revise o achado com o time responsável e registre a correção ou exceção formal."


class RemediationAgent(BaseAgent):
    metadata = AgentMetadata(
        id="remediation",
        name="Vulnerability Remediation Agent",
        group="security",
        objective="Sugerir correções técnicas para vulnerabilidades confirmadas.",
        responsibilities=[
            "Priorizar por severidade/CVSS",
            "Produzir recomendações acionáveis por achado",
        ],
        limits=[
            "Nunca altera código automaticamente",
            "Nunca aprova a própria correção (aprovação humana)",
        ],
        inputs=["context.findings classificados"],
        outputs=["Recomendações priorizadas"],
        tools=[],
        dependencies=["security-triage"],
    )

    def execute(self, context: ExecutionContext) -> AgentResult:
        relevant = [
            f
            for f in context.findings
            if f.classification in (Classification.CONFIRMED, Classification.NEEDS_REVIEW)
        ]
        if not relevant:
            return self.skipped("Remediação: nenhum achado confirmado/em revisão")
        relevant.sort(key=lambda f: (-f.severity.rank, -(f.cvss or 0)))
        recommendations = [
            f"[{f.severity.value}] {f.title} — {recommendation_for(f)}" for f in relevant
        ]
        return self.success(
            f"Remediação: {len(recommendations)} recomendações priorizadas "
            "(nenhuma alteração aplicada automaticamente)",
            recommendations=recommendations,
        )
