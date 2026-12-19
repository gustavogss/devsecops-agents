"""Adaptador Ruff (qualidade/lint, MIT). Achados são de qualidade (LOW/INFO)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from core.models import Finding, IntegrationConfig, Severity
from integrations.base import (
    AdapterResult,
    IntegrationError,
    ToolUnavailable,
    make_finding,
    run_tool,
)

_SECURITY_PREFIXES = ("S",)  # regras flake8-bandit do Ruff


def parse_ruff_json(data: list[dict[str, Any]], *, agent: str = "sast") -> list[Finding]:
    findings: list[Finding] = []
    for item in data:
        code = item.get("code") or ""
        is_security = code.startswith(_SECURITY_PREFIXES)
        location = item.get("location") or {}
        findings.append(
            make_finding(
                agent=agent,
                tool="ruff",
                title=f"{code}: {item.get('message', 'Achado Ruff')}",
                severity=Severity.MEDIUM if is_security else Severity.LOW,
                rule_id=code,
                file_path=item.get("filename"),
                line_start=location.get("row"),
                recommendation="Aplique a correção sugerida pelo Ruff (ruff check --fix).",
                references=[item["url"]] if item.get("url") else [],
            )
        )
    return findings


def run_ruff(
    target: Path, config: IntegrationConfig, *, timeout_seconds: float = 120.0
) -> AdapterResult:
    if not config.enabled:
        raise ToolUnavailable("Integração ruff desabilitada na configuração")
    result = run_tool(
        ["ruff", "check", "--output-format", "json", str(target)],
        timeout_seconds=timeout_seconds,
        ok_returncodes=(0, 1),
    )
    try:
        data = json.loads(result.stdout or "[]")
    except json.JSONDecodeError as exc:
        raise IntegrationError("Saída do Ruff não é JSON válido") from exc
    return AdapterResult(tool="ruff", findings=parse_ruff_json(data), raw=result.stdout)
