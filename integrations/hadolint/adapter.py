"""Adaptador Hadolint (GPL-3.0): lint de Dockerfile."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from core.models import Finding, IntegrationConfig
from integrations.base import (
    AdapterResult,
    IntegrationError,
    ToolUnavailable,
    make_finding,
    normalize_severity,
    run_tool,
)

_LEVEL_MAP = {"error": "HIGH", "warning": "MEDIUM", "info": "LOW", "style": "INFO"}


def parse_hadolint_json(
    data: list[dict[str, Any]], *, agent: str = "container"
) -> list[Finding]:
    findings: list[Finding] = []
    for item in data:
        findings.append(
            make_finding(
                agent=agent,
                tool="hadolint",
                title=f"{item.get('code', '')}: {item.get('message', 'Achado Hadolint')}",
                severity=normalize_severity(_LEVEL_MAP.get(item.get("level", ""), "MEDIUM")),
                rule_id=item.get("code", ""),
                file_path=item.get("file"),
                line_start=item.get("line"),
                recommendation="Corrija o Dockerfile conforme a regra do Hadolint.",
            )
        )
    return findings


def run_hadolint(
    dockerfile: Path, config: IntegrationConfig, *, timeout_seconds: float = 120.0
) -> AdapterResult:
    if not config.enabled:
        raise ToolUnavailable("Integração hadolint desabilitada na configuração")
    if not dockerfile.is_file():
        raise ToolUnavailable(f"Dockerfile não encontrado: {dockerfile}")
    result = run_tool(
        ["hadolint", "--format", "json", str(dockerfile)],
        timeout_seconds=timeout_seconds,
        ok_returncodes=(0, 1),
    )
    try:
        data = json.loads(result.stdout or "[]")
    except json.JSONDecodeError as exc:
        raise IntegrationError("Saída do Hadolint não é JSON válido") from exc
    return AdapterResult(tool="hadolint", findings=parse_hadolint_json(data), raw=result.stdout)
