"""Segurança de execução: sanitização, caminhos e comandos controlados.

Regras:
- Nenhum comando roda via shell; apenas binários em allowlist, com
  argumentos em lista e timeout obrigatório.
- Logs e evidências nunca carregam segredos nem PII desnecessária.
- Caminhos de entrada são validados contra path traversal.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess  # uso controlado por allowlist, sem shell # nosec B404
from dataclasses import dataclass
from pathlib import Path

_ALLOWED_BINARIES = frozenset(
    {
        "semgrep",
        "opengrep",
        "bandit",
        "ruff",
        "pip-audit",
        "trivy",
        "gitleaks",
        "checkov",
        "hadolint",
        "dependency-check",
        "dependency-check.sh",
        "zap.sh",
        "git",
    }
)

_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._\-]{8,}"), r"\1[REDACTED]"),
    (
        re.compile(r"(?i)\b(password|passwd|pwd|token|secret|api[_-]?key)\s*[:=]\s*\S+"),
        r"\1=[REDACTED]",
    ),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED-AWS-KEY]"),
    (re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"), "[REDACTED-GITHUB-TOKEN]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "[REDACTED-GITHUB-TOKEN]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "[REDACTED-PRIVATE-KEY]"),
    (re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.]+\b"), "[REDACTED-EMAIL]"),
    (re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b"), "[REDACTED-CPF]"),
]


def sanitize_text(value: str, max_length: int = 5000) -> str:
    """Remove segredos/PII de texto destinado a logs, relatórios e evidências."""
    text = value or ""
    for pattern, replacement in _SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    if len(text) > max_length:
        text = text[:max_length] + "…[truncado]"
    return text


class SecurityError(Exception):
    """Violação de uma regra de segurança de execução."""


def validate_path_within(base: Path, candidate: Path) -> Path:
    """Garante que ``candidate`` está dentro de ``base`` (anti-traversal)."""
    base_resolved = base.resolve()
    candidate_resolved = (base_resolved / candidate).resolve() if not candidate.is_absolute() \
        else candidate.resolve()
    if candidate_resolved != base_resolved and base_resolved not in candidate_resolved.parents:
        raise SecurityError(f"Caminho fora do diretório permitido: {candidate}")
    return candidate_resolved


def safe_join(base: Path, *parts: str) -> Path:
    """Junta partes de caminho rejeitando ``..`` e caminhos absolutos."""
    for part in parts:
        if Path(part).is_absolute() or ".." in Path(part).parts:
            raise SecurityError(f"Componente de caminho inseguro: {part!r}")
    return validate_path_within(base, base.joinpath(*parts))


@dataclass(frozen=True)
class CommandResult:
    """Resultado de um comando externo controlado."""

    argv: list[str]
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


class CommandRunner:
    """Executa ferramentas externas com allowlist, sem shell e com timeout."""

    def __init__(self, timeout_seconds: float = 300.0, max_output_bytes: int = 5_000_000):
        self.timeout_seconds = timeout_seconds
        self.max_output_bytes = max_output_bytes

    @staticmethod
    def is_allowed(binary: str) -> bool:
        return Path(binary).name in _ALLOWED_BINARIES

    @staticmethod
    def available(binary: str) -> bool:
        return shutil.which(binary) is not None

    def run(
        self,
        argv: list[str],
        *,
        cwd: Path | None = None,
        timeout_seconds: float | None = None,
    ) -> CommandResult:
        if not argv:
            raise SecurityError("Comando vazio")
        binary = Path(argv[0]).name
        if binary not in _ALLOWED_BINARIES:
            raise SecurityError(f"Binário não permitido pela allowlist: {binary}")
        resolved = shutil.which(argv[0])
        if resolved is None:
            raise SecurityError(f"Ferramenta não encontrada no PATH: {binary}")
        for arg in argv[1:]:
            if "\x00" in arg:
                raise SecurityError("Argumento contém byte nulo")
        env = {
            key: os.environ[key]
            for key in ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR")
            if key in os.environ
        }
        timeout = timeout_seconds or self.timeout_seconds
        try:
            completed = subprocess.run(  # allowlist, shell=False, timeout # nosec B603
                [resolved, *argv[1:]],
                cwd=str(cwd) if cwd else None,
                env=env,
                shell=False,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            return CommandResult(
                argv=[binary, *argv[1:]],
                returncode=completed.returncode,
                stdout=completed.stdout[: self.max_output_bytes],
                stderr=sanitize_text(completed.stderr, max_length=4000),
            )
        except subprocess.TimeoutExpired as exc:
            stdout = exc.stdout.decode() if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            return CommandResult(
                argv=[binary, *argv[1:]],
                returncode=-1,
                stdout=stdout[: self.max_output_bytes],
                stderr=f"Timeout após {timeout}s",
                timed_out=True,
            )
