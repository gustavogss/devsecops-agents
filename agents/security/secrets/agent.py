"""Secret Scanning Agent: Gitleaks + scanner interno de padrões (redigido)."""

from __future__ import annotations

import re
from pathlib import Path

from agents.common import collect, result_from_collection
from core.base import BaseAgent
from core.models import AgentMetadata, AgentResult, ExecutionContext, Finding, Severity
from integrations.base import AdapterResult
from integrations.gitleaks.adapter import run_gitleaks

_PATTERNS: list[tuple[str, re.Pattern[str], Severity]] = [
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), Severity.CRITICAL),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), Severity.CRITICAL),
    ("github-pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), Severity.CRITICAL),
    ("private-key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), Severity.CRITICAL),
    (
        "generic-assignment",
        re.compile(
            r"(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?token)\b\s*[:=]\s*"
            r"['\"]([^'\"]{16,})['\"]"
        ),
        Severity.HIGH,
    ),
]
_PLACEHOLDERS = ("example", "exemplo", "changeme", "placeholder", "your-", "xxx", "test", "fake")
_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}
_TEXT_SUFFIXES = {
    ".py", ".js", ".ts", ".tsx", ".json", ".yaml", ".yml", ".toml", ".env",
    ".txt", ".md", ".sh", ".cfg", ".ini", ".xml", ".properties", "",
}


def scan_builtin(target: Path, *, agent_id: str = "secrets") -> AdapterResult:
    """Scanner interno: encontra padrões sem jamais expor o valor do segredo."""
    findings: list[Finding] = []
    scanned = 0
    candidates = [target] if target.is_file() else sorted(target.rglob("*"))
    for path in candidates:
        if scanned > 5000:
            break
        if any(part in _SKIP_DIRS for part in path.parts):
            continue
        if not path.is_file() or path.suffix.lower() not in _TEXT_SUFFIXES:
            continue
        if path.stat().st_size > 1_000_000:
            continue
        scanned += 1
        try:
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        relative = str(path.relative_to(target)) if target.is_dir() else path.name
        for number, line in enumerate(lines, start=1):
            for rule_id, pattern, severity in _PATTERNS:
                match = pattern.search(line)
                if not match:
                    continue
                value = match.group(2) if match.lastindex and match.lastindex >= 2 else ""
                if value and any(p in value.lower() for p in _PLACEHOLDERS):
                    continue
                if relative.endswith(".env.example"):
                    continue
                findings.append(
                    Finding(
                        title=f"Possível segredo exposto ({rule_id})",
                        severity=severity,
                        agent=agent_id,
                        tool="builtin-secret-scan",
                        rule_id=rule_id,
                        cwe="CWE-798",
                        file_path=relative,
                        line_start=number,
                        evidence="[valor redigido]",
                        recommendation=(
                            "Revogue/rotacione a credencial, remova do código e do "
                            "histórico e mova para CI secret/cofre."
                        ),
                    )
                )
    return AdapterResult(
        tool="builtin-secret-scan",
        findings=findings,
        metrics={"files_scanned": float(scanned)},
    )


class SecretsAgent(BaseAgent):
    metadata = AgentMetadata(
        id="secrets",
        name="Secret Scanning Agent",
        group="security",
        objective="Identificar credenciais e segredos expostos no repositório.",
        responsibilities=[
            "Escanear arquivos com padrões internos e Gitleaks",
            "Nunca expor o valor do segredo em achados/logs",
        ],
        limits=["Somente leitura", "Não revoga credenciais automaticamente"],
        inputs=["target_path", "config.integrations[gitleaks]"],
        outputs=["Finding[] redigidos"],
        tools=["gitleaks", "builtin-secret-scan"],
        dependencies=[],
    )

    def execute(self, context: ExecutionContext) -> AgentResult:
        config = context.config
        attempts: list = [("builtin-secret-scan", lambda: scan_builtin(context.target_path))]
        if config.integration("gitleaks").enabled:
            attempts.append((
                "gitleaks",
                lambda: run_gitleaks(
                    context.target_path,
                    config.integration("gitleaks"),
                    timeout_seconds=config.timeout_seconds,
                ),
            ))
        return result_from_collection(self, collect(attempts), label="Secret Scanning")
