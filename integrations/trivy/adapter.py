"""Adaptador Trivy (Apache-2.0): vulnerabilidades, IaC e secrets."""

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


def parse_trivy_json(data: dict[str, Any], *, agent: str = "sca") -> list[Finding]:
    findings: list[Finding] = []
    for result in data.get("Results", []):
        target = result.get("Target", "?")
        for vuln in result.get("Vulnerabilities") or []:
            cvss = None
            for vendor in (vuln.get("CVSS") or {}).values():
                if isinstance(vendor, dict) and vendor.get("V3Score") is not None:
                    cvss = float(vendor["V3Score"])
                    break
            vuln_id = vuln.get("VulnerabilityID", "")
            findings.append(
                make_finding(
                    agent=agent,
                    tool="trivy",
                    title=(
                        f"{vuln.get('PkgName', '?')} {vuln.get('InstalledVersion', '?')} "
                        f"({vuln_id})"
                    ),
                    severity=normalize_severity(vuln.get("Severity", "MEDIUM")),
                    rule_id=vuln_id,
                    cve=vuln_id if vuln_id.startswith("CVE-") else None,
                    cwe=(vuln.get("CweIDs") or [None])[0],
                    cvss=cvss,
                    file_path=target,
                    description=(vuln.get("Description") or vuln.get("Title") or "")[:2000],
                    evidence=f"alvo={target}",
                    recommendation=(
                        f"Atualize para {vuln['FixedVersion']}."
                        if vuln.get("FixedVersion")
                        else "Sem versão corrigida publicada; avalie mitigação/substituição."
                    ),
                    references=[vuln["PrimaryURL"]] if vuln.get("PrimaryURL") else [],
                )
            )
        for misconfig in result.get("Misconfigurations") or []:
            cause = misconfig.get("CauseMetadata") or {}
            findings.append(
                make_finding(
                    agent="iac",
                    tool="trivy",
                    title=misconfig.get("Title", "Configuração insegura"),
                    severity=normalize_severity(misconfig.get("Severity", "MEDIUM")),
                    rule_id=misconfig.get("ID", ""),
                    file_path=target,
                    line_start=cause.get("StartLine"),
                    description=(misconfig.get("Description") or "")[:2000],
                    recommendation=misconfig.get("Resolution", ""),
                )
            )
        for secret in result.get("Secrets") or []:
            findings.append(
                make_finding(
                    agent="secrets",
                    tool="trivy",
                    title=(
                        "Possível segredo exposto: "
                        f"{secret.get('Title', secret.get('RuleID', ''))}"
                    ),
                    severity=normalize_severity(secret.get("Severity", "HIGH")),
                    rule_id=secret.get("RuleID", ""),
                    file_path=target,
                    line_start=secret.get("StartLine"),
                    evidence="[valor redigido]",
                    recommendation="Revogue/rotacione o segredo e remova do histórico.",
                )
            )
    return findings


def run_trivy(
    target: Path,
    config: IntegrationConfig,
    *,
    mode: str = "fs",
    timeout_seconds: float = 600.0,
) -> AdapterResult:
    if not config.enabled:
        raise ToolUnavailable("Integração trivy desabilitada na configuração")
    if mode not in ("fs", "image", "config"):
        raise IntegrationError("mode do Trivy deve ser fs, image ou config")
    subject = str(config.options.get("image", target)) if mode == "image" else str(target)
    result = run_tool(
        ["trivy", mode, "--format", "json", "--quiet", subject],
        timeout_seconds=timeout_seconds,
        ok_returncodes=(0, 1),
    )
    try:
        data = json.loads(result.stdout or "{}")
    except json.JSONDecodeError as exc:
        raise IntegrationError("Saída do Trivy não é JSON válido") from exc
    agent = {"fs": "sca", "image": "container", "config": "iac"}[mode]
    return AdapterResult(
        tool="trivy", findings=parse_trivy_json(data, agent=agent), raw=result.stdout
    )
