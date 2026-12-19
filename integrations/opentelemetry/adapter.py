"""Auditoria de instrumentação OpenTelemetry (Apache-2.0) no projeto-alvo."""

from __future__ import annotations

import re
from pathlib import Path

from core.models import Finding, Severity
from integrations.base import AdapterResult, make_finding

_DEPENDENCY_FILES = ("requirements.txt", "pyproject.toml", "package.json", "go.mod", "pom.xml")
_CODE_PATTERNS = [
    re.compile(r"opentelemetry", re.IGNORECASE),
    re.compile(r"@opentelemetry/", re.IGNORECASE),
    re.compile(r"go\.opentelemetry\.io", re.IGNORECASE),
]
_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}


def audit_instrumentation(target: Path, *, agent: str = "observability-audit") -> AdapterResult:
    """Verifica dependências, variáveis OTEL_* e uso no código (somente leitura)."""
    findings: list[Finding] = []
    has_dependency = False
    has_code = False
    has_env_example = False

    for name in _DEPENDENCY_FILES:
        path = target / name
        if path.is_file() and "opentelemetry" in path.read_text(
            encoding="utf-8", errors="ignore"
        ).lower():
            has_dependency = True
    env_example = target / ".env.example"
    if env_example.is_file() and "OTEL_" in env_example.read_text(
        encoding="utf-8", errors="ignore"
    ):
        has_env_example = True
    scanned = 0
    for path in target.rglob("*"):
        if scanned > 2000:
            break
        if any(part in _SKIP_DIRS for part in path.parts):
            continue
        if path.is_file() and path.suffix in (".py", ".js", ".ts", ".go", ".java"):
            scanned += 1
            text = path.read_text(encoding="utf-8", errors="ignore")[:200_000]
            if any(pattern.search(text) for pattern in _CODE_PATTERNS):
                has_code = True
                break

    if not has_dependency and not has_code:
        findings.append(
            make_finding(
                agent=agent,
                tool="opentelemetry-audit",
                title="Instrumentação OpenTelemetry não detectada",
                severity=Severity.MEDIUM,
                rule_id="otel-missing-instrumentation",
                evidence=f"arquivos de código verificados={scanned}",
                recommendation=(
                    "Adicione o SDK/auto-instrumentação do OpenTelemetry e exporte "
                    "traces/métricas/logs via OTLP para o coletor."
                ),
            )
        )
    elif has_dependency and not has_code:
        findings.append(
            make_finding(
                agent=agent,
                tool="opentelemetry-audit",
                title="Dependência OTel presente sem uso detectado no código",
                severity=Severity.LOW,
                rule_id="otel-unused-dependency",
                recommendation="Inicialize o tracer/meter provider ou remova a dependência.",
            )
        )
    if not has_env_example:
        findings.append(
            make_finding(
                agent=agent,
                tool="opentelemetry-audit",
                title="Variáveis OTEL_* não documentadas em .env.example",
                severity=Severity.LOW,
                rule_id="otel-env-undocumented",
                recommendation="Documente OTEL_EXPORTER_OTLP_ENDPOINT e OTEL_SERVICE_NAME.",
            )
        )
    return AdapterResult(
        tool="opentelemetry-audit",
        findings=findings,
        metrics={
            "otel_dependency": float(has_dependency),
            "otel_code_usage": float(has_code),
            "otel_env_documented": float(has_env_example),
        },
    )
