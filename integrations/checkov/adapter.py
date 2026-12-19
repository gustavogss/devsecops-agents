"""Adaptador Checkov (Apache-2.0): segurança de IaC."""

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


def parse_checkov_json(data: Any, *, agent: str = "iac") -> list[Finding]:
    blocks = data if isinstance(data, list) else [data]
    findings: list[Finding] = []
    for block in blocks:
        results = (block or {}).get("results", {})
        for item in results.get("failed_checks", []):
            line_range = item.get("file_line_range") or [None, None]
            findings.append(
                make_finding(
                    agent=agent,
                    tool="checkov",
                    title=item.get("check_name", "Configuração insegura de IaC"),
                    severity=normalize_severity(item.get("severity") or "MEDIUM"),
                    rule_id=item.get("check_id", ""),
                    file_path=(item.get("file_path") or "").lstrip("/") or None,
                    line_start=line_range[0],
                    line_end=line_range[1] if len(line_range) > 1 else None,
                    evidence=f"recurso={item.get('resource', '?')}",
                    recommendation="Ajuste a configuração conforme a política do Checkov.",
                    references=[item["guideline"]] if item.get("guideline") else [],
                )
            )
    return findings


def run_checkov(
    target: Path, config: IntegrationConfig, *, timeout_seconds: float = 600.0
) -> AdapterResult:
    if not config.enabled:
        raise ToolUnavailable("Integração checkov desabilitada na configuração")
    result = run_tool(
        ["checkov", "-d", str(target), "-o", "json", "--quiet", "--compact"],
        timeout_seconds=timeout_seconds,
        ok_returncodes=(0, 1),
    )
    try:
        data = json.loads(result.stdout or "{}")
    except json.JSONDecodeError as exc:
        raise IntegrationError("Saída do Checkov não é JSON válido") from exc
    return AdapterResult(tool="checkov", findings=parse_checkov_json(data), raw=result.stdout)
