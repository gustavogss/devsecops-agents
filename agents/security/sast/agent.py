"""SAST Agent: Semgrep/Opengrep, Bandit, Ruff e SonarQube via adaptadores."""

from __future__ import annotations

from agents.common import collect, result_from_collection
from core.base import BaseAgent
from core.models import AgentMetadata, AgentResult, ExecutionContext
from integrations.bandit.adapter import run_bandit
from integrations.ruff.adapter import run_ruff
from integrations.semgrep.adapter import run_semgrep
from integrations.sonarqube.adapter import fetch_sonarqube_issues


class SastAgent(BaseAgent):
    metadata = AgentMetadata(
        id="sast",
        name="SAST Agent",
        group="security",
        objective="Analisar o código-fonte em busca de vulnerabilidades.",
        responsibilities=[
            "Executar scanners SAST habilitados",
            "Normalizar achados com CWE e localização",
        ],
        limits=[
            "Somente leitura do código-alvo",
            "Ferramenta ausente/desabilitada gera SKIPPED, nunca sucesso falso",
        ],
        inputs=["target_path", "config.integrations[semgrep|bandit|ruff|sonarqube]"],
        outputs=["Finding[] normalizados"],
        tools=["semgrep", "opengrep", "bandit", "ruff", "sonarqube"],
        dependencies=[],
    )

    def execute(self, context: ExecutionContext) -> AgentResult:
        config = context.config
        target = context.target_path
        timeout = config.timeout_seconds
        attempts = []
        if config.integration("semgrep").enabled or config.integration("opengrep").enabled:
            cfg = config.integration("semgrep")
            if not cfg.enabled:
                cfg = config.integration("opengrep")
            attempts.append(("semgrep", lambda: run_semgrep(target, cfg, timeout_seconds=timeout)))
        if config.integration("bandit").enabled:
            attempts.append((
                "bandit",
                lambda: run_bandit(target, config.integration("bandit"), timeout_seconds=timeout),
            ))
        if config.integration("ruff").enabled:
            attempts.append((
                "ruff",
                lambda: run_ruff(target, config.integration("ruff"), timeout_seconds=timeout),
            ))
        if config.integration("sonarqube").enabled:
            attempts.append((
                "sonarqube",
                lambda: fetch_sonarqube_issues(config.integration("sonarqube")),
            ))
        if not attempts:
            return self.skipped(
                "SAST: nenhuma integração habilitada "
                "(habilite semgrep, bandit, ruff ou sonarqube na configuração)"
            )
        return result_from_collection(self, collect(attempts), label="SAST")
