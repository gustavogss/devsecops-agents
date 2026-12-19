"""IaC Security Agent: Checkov, Trivy config e padrões inseguros internos."""

from __future__ import annotations

import re
from pathlib import Path

from agents.common import collect, result_from_collection
from core.base import BaseAgent
from core.models import AgentMetadata, AgentResult, ExecutionContext, Finding, Severity
from integrations.base import AdapterResult
from integrations.checkov.adapter import run_checkov
from integrations.trivy.adapter import run_trivy

_RULES: list[tuple[str, re.Pattern[str], Severity, str]] = [
    (
        "iac-open-ingress",
        re.compile(r"0\.0\.0\.0/0"),
        Severity.HIGH,
        "Restrinja o CIDR de entrada ao mínimo necessário.",
    ),
    (
        "iac-privileged-container",
        re.compile(r"privileged\s*:\s*true"),
        Severity.CRITICAL,
        "Remova privileged: true do workload.",
    ),
    (
        "iac-run-as-root",
        re.compile(r"runAsUser\s*:\s*0\b"),
        Severity.HIGH,
        "Execute com runAsNonRoot: true e UID não-zero.",
    ),
    (
        "iac-public-bucket",
        re.compile(r"(?i)acl\s*=\s*\"public-read|publicly_accessible\s*=\s*true"),
        Severity.HIGH,
        "Bloqueie acesso público ao recurso de armazenamento/banco.",
    ),
    (
        "iac-encryption-disabled",
        re.compile(r"(?i)(encrypted|encryption)\s*[:=]\s*(false|\"false\")"),
        Severity.MEDIUM,
        "Habilite criptografia em repouso.",
    ),
    (
        "iac-host-network",
        re.compile(r"hostNetwork\s*:\s*true"),
        Severity.MEDIUM,
        "Evite hostNetwork; use rede do cluster com NetworkPolicy.",
    ),
]
_SUFFIXES = {".tf", ".yaml", ".yml", ".json", ".hcl"}
_SKIP_DIRS = {".git", "node_modules", ".venv", "__pycache__"}


def scan_iac_builtin(target: Path, *, agent_id: str = "iac") -> AdapterResult:
    findings: list[Finding] = []
    scanned = 0
    candidates = [target] if target.is_file() else sorted(target.rglob("*"))
    for path in candidates:
        if scanned > 3000:
            break
        if any(part in _SKIP_DIRS for part in path.parts):
            continue
        if not path.is_file() or path.suffix.lower() not in _SUFFIXES:
            continue
        if path.stat().st_size > 1_000_000:
            continue
        scanned += 1
        relative = str(path.relative_to(target)) if target.is_dir() else path.name
        for number, line in enumerate(
            path.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1
        ):
            for rule_id, pattern, severity, recommendation in _RULES:
                if pattern.search(line):
                    findings.append(
                        Finding(
                            title=f"Configuração de IaC insegura ({rule_id})",
                            severity=severity,
                            agent=agent_id,
                            tool="iac-patterns",
                            rule_id=rule_id,
                            file_path=relative,
                            line_start=number,
                            evidence=line.strip()[:300],
                            recommendation=recommendation,
                        )
                    )
    return AdapterResult(
        tool="iac-patterns", findings=findings, metrics={"iac_files": float(scanned)}
    )


class IacAgent(BaseAgent):
    metadata = AgentMetadata(
        id="iac",
        name="IaC Security Agent",
        group="security",
        objective="Analisar infraestrutura como código em busca de configurações inseguras.",
        responsibilities=[
            "Executar Checkov/Trivy quando habilitados",
            "Aplicar padrões internos determinísticos",
        ],
        limits=["Somente leitura; não aplica terraform/kubectl"],
        inputs=["target_path", "config.integrations[checkov|trivy]"],
        outputs=["Finding[] de IaC"],
        tools=["checkov", "trivy", "iac-patterns"],
        dependencies=[],
    )

    def execute(self, context: ExecutionContext) -> AgentResult:
        config = context.config
        attempts: list = [("iac-patterns", lambda: scan_iac_builtin(context.target_path))]
        if config.integration("checkov").enabled:
            attempts.append((
                "checkov",
                lambda: run_checkov(
                    context.target_path, config.integration("checkov"),
                    timeout_seconds=config.timeout_seconds,
                ),
            ))
        if config.integration("trivy").enabled:
            attempts.append((
                "trivy-config",
                lambda: run_trivy(
                    context.target_path, config.integration("trivy"), mode="config",
                    timeout_seconds=config.timeout_seconds,
                ),
            ))
        return result_from_collection(self, collect(attempts), label="IaC Security")
