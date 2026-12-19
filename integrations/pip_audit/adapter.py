"""Adaptador pip-audit (SCA Python, Apache-2.0)."""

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


def parse_pip_audit_json(data: dict[str, Any], *, agent: str = "sca") -> list[Finding]:
    findings: list[Finding] = []
    for dependency in data.get("dependencies", []):
        name = dependency.get("name", "?")
        version = dependency.get("version", "?")
        for vuln in dependency.get("vulns", []):
            vuln_id = vuln.get("id", "")
            cve = vuln_id if vuln_id.upper().startswith("CVE-") else None
            aliases = [a for a in vuln.get("aliases", []) if str(a).upper().startswith("CVE-")]
            if cve is None and aliases:
                cve = aliases[0]
            fix_versions = vuln.get("fix_versions", [])
            findings.append(
                make_finding(
                    agent=agent,
                    tool="pip-audit",
                    title=f"{name} {version} vulnerável ({vuln_id})",
                    severity=Severity.HIGH,
                    rule_id=vuln_id,
                    cve=cve,
                    description=vuln.get("description", "")[:2000],
                    evidence=f"pacote={name} versão={version}",
                    recommendation=(
                        f"Atualize {name} para {', '.join(fix_versions)} ou superior."
                        if fix_versions
                        else f"Avalie substituir ou mitigar {name} (sem correção publicada)."
                    ),
                )
            )
    return findings


def run_pip_audit(
    requirements: Path, config: IntegrationConfig, *, timeout_seconds: float = 300.0
) -> AdapterResult:
    if not config.enabled:
        raise ToolUnavailable("Integração pip-audit desabilitada na configuração")
    if not requirements.is_file():
        raise ToolUnavailable(f"Arquivo de dependências não encontrado: {requirements}")
    result = run_tool(
        ["pip-audit", "-r", str(requirements), "--format", "json"],
        timeout_seconds=timeout_seconds,
        ok_returncodes=(0, 1),
    )
    try:
        data = json.loads(result.stdout or "{}")
    except json.JSONDecodeError as exc:
        raise IntegrationError("Saída do pip-audit não é JSON válido") from exc
    return AdapterResult(
        tool="pip-audit", findings=parse_pip_audit_json(data), raw=result.stdout
    )
