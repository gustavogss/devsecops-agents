"""SCA Agent: pip-audit, OWASP Dependency-Check e Trivy (filesystem)."""

from __future__ import annotations

from pathlib import Path

from agents.common import collect, result_from_collection
from core.base import BaseAgent
from core.models import AgentMetadata, AgentResult, ExecutionContext
from integrations.dependency_check.adapter import run_dependency_check
from integrations.pip_audit.adapter import run_pip_audit
from integrations.trivy.adapter import run_trivy


class ScaAgent(BaseAgent):
    metadata = AgentMetadata(
        id="sca",
        name="SCA Agent",
        group="security",
        objective="Auditar dependências e componentes de terceiros (CVEs).",
        responsibilities=[
            "Identificar bibliotecas vulneráveis e versões afetadas",
            "Indicar versões corrigidas quando publicadas",
        ],
        limits=["Não atualiza dependências automaticamente"],
        inputs=["target_path", "config.integrations[pip-audit|dependency-check|trivy]"],
        outputs=["Finding[] com CVE/CVSS"],
        tools=["pip-audit", "dependency-check", "trivy"],
        dependencies=[],
    )

    def execute(self, context: ExecutionContext) -> AgentResult:
        config = context.config
        target = context.target_path
        timeout = config.timeout_seconds
        attempts = []
        if config.integration("pip-audit").enabled:
            requirements = Path(
                str(config.integration("pip-audit").options.get(
                    "requirements", target / "requirements.txt"))
            )
            attempts.append((
                "pip-audit",
                lambda: run_pip_audit(
                    requirements, config.integration("pip-audit"), timeout_seconds=timeout
                ),
            ))
        if config.integration("dependency-check").enabled:
            attempts.append((
                "dependency-check",
                lambda: run_dependency_check(
                    target, config.integration("dependency-check"), timeout_seconds=timeout
                ),
            ))
        if config.integration("trivy").enabled:
            attempts.append((
                "trivy",
                lambda: run_trivy(
                    target, config.integration("trivy"), mode="fs", timeout_seconds=timeout
                ),
            ))
        if not attempts:
            return self.skipped(
                "SCA: nenhuma integração habilitada "
                "(habilite pip-audit, dependency-check ou trivy)"
            )
        return result_from_collection(self, collect(attempts), label="SCA")
