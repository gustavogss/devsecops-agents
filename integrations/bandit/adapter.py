"""Adaptador Bandit (SAST Python, Apache-2.0)."""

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

_CONFIDENCE_BONUS = {"HIGH": 0, "MEDIUM": 0, "LOW": -1}


def parse_bandit_json(data: dict[str, Any], *, agent: str = "sast") -> list[Finding]:
    findings: list[Finding] = []
    for item in data.get("results", []):
        severity = normalize_severity(item.get("issue_severity", "MEDIUM"))
        cwe = (item.get("issue_cwe") or {}).get("id")
        findings.append(
            make_finding(
                agent=agent,
                tool="bandit",
                title=item.get("issue_text", "Achado Bandit"),
                severity=severity,
                rule_id=item.get("test_id", ""),
                cwe=f"CWE-{cwe}" if cwe else None,
                file_path=item.get("filename"),
                line_start=item.get("line_number"),
                evidence=(item.get("code") or "")[:500],
                recommendation="Corrija o padrão inseguro indicado pelo Bandit.",
                references=[item["more_info"]] if item.get("more_info") else [],
            )
        )
    return findings


def run_bandit(
    target: Path, config: IntegrationConfig, *, timeout_seconds: float = 300.0
) -> AdapterResult:
    if not config.enabled:
        raise ToolUnavailable("Integração bandit desabilitada na configuração")
    result = run_tool(
        ["bandit", "-r", str(target), "-f", "json", "-q"],
        timeout_seconds=timeout_seconds,
        ok_returncodes=(0, 1),
    )
    try:
        data = json.loads(result.stdout or "{}")
    except json.JSONDecodeError as exc:
        raise IntegrationError("Saída do Bandit não é JSON válido") from exc
    return AdapterResult(tool="bandit", findings=parse_bandit_json(data), raw=result.stdout)
