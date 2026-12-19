"""Container Security Agent: Hadolint, Trivy (imagem) e checagens de Dockerfile."""

from __future__ import annotations

import re
from pathlib import Path

from agents.common import collect, result_from_collection
from core.base import BaseAgent
from core.models import AgentMetadata, AgentResult, ExecutionContext, Finding, Severity
from integrations.base import AdapterResult
from integrations.hadolint.adapter import run_hadolint
from integrations.trivy.adapter import run_trivy


def check_dockerfile(path: Path, *, agent_id: str = "container") -> list[Finding]:
    """Checagens determinísticas de boas práticas de Dockerfile."""
    findings: list[Finding] = []
    lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    has_user = False
    has_healthcheck = False

    def add(title: str, severity: Severity, rule: str, line: int | None, rec: str) -> None:
        findings.append(
            Finding(
                title=title, severity=severity, agent=agent_id, tool="dockerfile-checks",
                rule_id=rule, file_path=path.name, line_start=line, recommendation=rec,
            )
        )

    for number, raw in enumerate(lines, start=1):
        line = raw.strip()
        upper = line.upper()
        if upper.startswith("FROM "):
            image = line.split()[1] if len(line.split()) > 1 else ""
            if image.endswith(":latest") or (":" not in image and "@" not in image):
                add(
                    f"Imagem base sem versão fixada: {image}", Severity.MEDIUM,
                    "docker-unpinned-base", number,
                    "Fixe a imagem base por versão (idealmente digest).",
                )
        if upper.startswith("USER "):
            has_user = True
            if line.split()[1] in ("root", "0"):
                add(
                    "Container executa como root", Severity.HIGH,
                    "docker-root-user", number,
                    "Crie um usuário sem privilégios e use USER <usuario>.",
                )
        if upper.startswith("HEALTHCHECK"):
            has_healthcheck = True
        if re.search(r"(curl|wget)[^|]*\|\s*(sh|bash)", line):
            add(
                "Download executado diretamente no shell (curl | sh)", Severity.HIGH,
                "docker-curl-pipe-shell", number,
                "Baixe, verifique checksum/assinatura e só então execute.",
            )
        if upper.startswith("ADD ") and ("http://" in line or "https://" in line):
            add(
                "ADD com URL remota sem verificação", Severity.MEDIUM,
                "docker-add-url", number,
                "Prefira COPY local ou download com verificação de integridade.",
            )
        if re.search(r"(?i)\b(ENV|ARG)\b.*(password|secret|token|api[_-]?key)\s*=", line):
            add(
                "Segredo em ENV/ARG do Dockerfile", Severity.CRITICAL,
                "docker-secret-env", number,
                "Use build secrets/CI secrets; nunca grave segredo na imagem.",
            )
    if not has_user:
        add(
            "Dockerfile sem USER (executa como root por padrão)", Severity.HIGH,
            "docker-missing-user", None,
            "Adicione usuário sem privilégios e a instrução USER.",
        )
    if not has_healthcheck:
        add(
            "Dockerfile sem HEALTHCHECK", Severity.LOW,
            "docker-missing-healthcheck", None,
            "Defina HEALTHCHECK para orquestradores detectarem falhas.",
        )
    return findings


def scan_dockerfiles(target: Path) -> AdapterResult:
    dockerfiles = []
    if target.is_file() and target.name.startswith("Dockerfile"):
        dockerfiles = [target]
    elif target.is_dir():
        dockerfiles = [
            p for p in sorted(target.rglob("Dockerfile*"))
            if p.is_file() and ".git" not in p.parts
        ][:20]
    findings: list[Finding] = []
    for dockerfile in dockerfiles:
        findings.extend(check_dockerfile(dockerfile))
    return AdapterResult(
        tool="dockerfile-checks",
        findings=findings,
        metrics={"dockerfiles": float(len(dockerfiles))},
    )


class ContainerAgent(BaseAgent):
    metadata = AgentMetadata(
        id="container",
        name="Container Security Agent",
        group="security",
        objective="Analisar Dockerfiles e imagens (vulnerabilidades e privilégios).",
        responsibilities=[
            "Verificar usuário root, imagem base, segredos e healthcheck",
            "Executar Hadolint e Trivy quando habilitados",
        ],
        limits=["Não constrói nem publica imagens"],
        inputs=["target_path", "config.integrations[hadolint|trivy]"],
        outputs=["Finding[] de container"],
        tools=["hadolint", "trivy", "dockerfile-checks"],
        dependencies=[],
    )

    def execute(self, context: ExecutionContext) -> AgentResult:
        config = context.config
        target = context.target_path
        attempts: list = [("dockerfile-checks", lambda: scan_dockerfiles(target))]
        dockerfile = target / "Dockerfile" if target.is_dir() else target
        if config.integration("hadolint").enabled:
            attempts.append((
                "hadolint",
                lambda: run_hadolint(
                    dockerfile, config.integration("hadolint"),
                    timeout_seconds=config.timeout_seconds,
                ),
            ))
        trivy_config = config.integration("trivy")
        if trivy_config.enabled and trivy_config.options.get("image"):
            attempts.append((
                "trivy-image",
                lambda: run_trivy(
                    target, trivy_config, mode="image",
                    timeout_seconds=config.timeout_seconds,
                ),
            ))
        return result_from_collection(self, collect(attempts), label="Container Security")
