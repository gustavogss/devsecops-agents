"""Adaptador Semgrep Community Edition / Opengrep (SAST, JSON/SARIF)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from core.models import Finding, IntegrationConfig
from core.security import CommandRunner
from integrations.base import (
    AdapterResult,
    IntegrationError,
    ToolUnavailable,
    make_finding,
    normalize_severity,
    run_tool,
)


def parse_semgrep_json(data: dict[str, Any], *, agent: str = "sast") -> list[Finding]:
    findings: list[Finding] = []
    for item in data.get("results", []):
        extra = item.get("extra", {})
        metadata = extra.get("metadata", {})
        cwe_raw = metadata.get("cwe")
        cwe = None
        if isinstance(cwe_raw, list) and cwe_raw:
            cwe = str(cwe_raw[0]).split(":")[0].strip()
        elif isinstance(cwe_raw, str):
            cwe = cwe_raw.split(":")[0].strip()
        findings.append(
            make_finding(
                agent=agent,
                tool="semgrep",
                title=extra.get("message") or item.get("check_id", "Achado Semgrep"),
                severity=normalize_severity(extra.get("severity", "WARNING")),
                rule_id=item.get("check_id", ""),
                cwe=cwe if cwe and cwe.upper().startswith("CWE-") else None,
                file_path=item.get("path"),
                line_start=(item.get("start") or {}).get("line"),
                line_end=(item.get("end") or {}).get("line"),
                evidence=(extra.get("lines") or "")[:500],
                recommendation="Revise o padrão apontado e aplique a correção da regra.",
                references=list(metadata.get("references", []))[:5],
            )
        )
    return findings


def run_semgrep(
    target: Path, config: IntegrationConfig, *, timeout_seconds: float = 300.0
) -> AdapterResult:
    if not config.enabled:
        raise ToolUnavailable("Integração semgrep desabilitada na configuração")
    binary = str(config.options.get("binary", "semgrep"))
    if binary not in ("semgrep", "opengrep"):
        raise IntegrationError("options.binary deve ser 'semgrep' ou 'opengrep'")
    if not CommandRunner.available(binary):
        fallback = "opengrep" if binary == "semgrep" else "semgrep"
        if CommandRunner.available(fallback):
            binary = fallback
        else:
            raise ToolUnavailable("Nem semgrep nem opengrep instalados no ambiente")
    rules = str(config.options.get("rules", "auto"))
    result = run_tool(
        [binary, "--json", "--quiet", "--config", rules, str(target)],
        timeout_seconds=timeout_seconds,
        ok_returncodes=(0, 1),
    )
    try:
        data = json.loads(result.stdout or "{}")
    except json.JSONDecodeError as exc:
        raise IntegrationError("Saída do Semgrep não é JSON válido") from exc
    return AdapterResult(
        tool=binary, findings=parse_semgrep_json(data), raw=result.stdout,
        metadata={"errors": len(data.get("errors", []))},
    )
