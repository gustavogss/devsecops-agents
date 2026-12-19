"""Adaptador OWASP Dependency-Check (SCA, Apache-2.0): parse de relatório.

O Dependency-Check é pesado (Java + base NVD); o adaptador consome o
relatório JSON/XML gerado na CI e, se o binário existir, também o executa.
"""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET  # DOCTYPE/entidades rejeitados abaixo # nosec B405
from pathlib import Path
from typing import Any

from core.models import Finding, IntegrationConfig, Severity
from integrations.base import (
    AdapterResult,
    IntegrationError,
    ToolUnavailable,
    make_finding,
    normalize_severity,
    run_tool,
)


def parse_dependency_check_json(data: dict[str, Any], *, agent: str = "sca") -> list[Finding]:
    findings: list[Finding] = []
    for dependency in data.get("dependencies", []):
        file_name = dependency.get("fileName", "?")
        for vuln in dependency.get("vulnerabilities", []):
            cvss = None
            for key in ("cvssv3", "cvssv2"):
                block = vuln.get(key) or {}
                if block.get("baseScore") is not None:
                    cvss = float(block["baseScore"])
                    break
            cwes = vuln.get("cwes") or []
            findings.append(
                make_finding(
                    agent=agent,
                    tool="dependency-check",
                    title=f"{file_name}: {vuln.get('name', 'vulnerabilidade')}",
                    severity=Severity.from_cvss(cvss)
                    if cvss is not None
                    else normalize_severity(vuln.get("severity", "MEDIUM")),
                    rule_id=vuln.get("name", ""),
                    cve=vuln.get("name") if str(vuln.get("name", "")).startswith("CVE-") else None,
                    cwe=str(cwes[0]) if cwes else None,
                    cvss=cvss,
                    description=(vuln.get("description") or "")[:2000],
                    evidence=f"dependência={file_name}",
                    recommendation="Atualize a dependência para uma versão corrigida.",
                )
            )
    return findings


def parse_dependency_check_xml(text: str, *, agent: str = "sca") -> list[Finding]:
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise IntegrationError("XML com DOCTYPE/entidades não é aceito (anti-XXE)")
    try:
        root = ET.fromstring(text)  # noqa: S314 - entidades rejeitadas acima # nosec B314
    except ET.ParseError as exc:
        raise IntegrationError(f"XML do Dependency-Check inválido: {exc}") from exc
    ns = {"dc": root.tag.split("}")[0].strip("{")} if root.tag.startswith("{") else {}

    def findall(element: ET.Element, path: str) -> list[ET.Element]:
        return element.findall(path, ns) if ns else element.findall(path.replace("dc:", ""))

    def findtext(element: ET.Element, path: str) -> str:
        node = element.find(path, ns) if ns else element.find(path.replace("dc:", ""))
        return (node.text or "").strip() if node is not None else ""

    findings: list[Finding] = []
    for dependency in findall(root, ".//dc:dependency"):
        file_name = findtext(dependency, "dc:fileName") or "?"
        for vuln in findall(dependency, ".//dc:vulnerability"):
            name = findtext(vuln, "dc:name")
            severity_text = findtext(vuln, "dc:severity")
            score_text = findtext(vuln, ".//dc:baseScore")
            cvss = float(score_text) if score_text else None
            findings.append(
                make_finding(
                    agent=agent,
                    tool="dependency-check",
                    title=f"{file_name}: {name}",
                    severity=Severity.from_cvss(cvss)
                    if cvss is not None
                    else normalize_severity(severity_text),
                    rule_id=name,
                    cve=name if name.startswith("CVE-") else None,
                    cvss=cvss,
                    description=findtext(vuln, "dc:description")[:2000],
                    evidence=f"dependência={file_name}",
                    recommendation="Atualize a dependência para uma versão corrigida.",
                )
            )
    return findings


def load_dependency_check_report(path: Path) -> AdapterResult:
    if not path.is_file():
        raise ToolUnavailable(f"Relatório do Dependency-Check não encontrado: {path}")
    text = path.read_text(encoding="utf-8", errors="replace")
    if path.suffix.lower() == ".xml":
        findings = parse_dependency_check_xml(text)
    else:
        findings = parse_dependency_check_json(json.loads(text))
    return AdapterResult(tool="dependency-check", findings=findings, raw=text[:200_000])


def run_dependency_check(
    target: Path, config: IntegrationConfig, *, timeout_seconds: float = 900.0
) -> AdapterResult:
    if not config.enabled:
        raise ToolUnavailable("Integração dependency-check desabilitada na configuração")
    report = config.options.get("report_path")
    if report:
        return load_dependency_check_report(Path(str(report)))
    result = run_tool(
        [
            "dependency-check",
            "--scan", str(target),
            "--format", "JSON",
            "--out", str(target / ".dependency-check"),
        ],
        timeout_seconds=timeout_seconds,
        ok_returncodes=(0, 1, 2),
    )
    report_path = target / ".dependency-check" / "dependency-check-report.json"
    if report_path.is_file():
        return load_dependency_check_report(report_path)
    raise IntegrationError(f"Dependency-Check não gerou relatório: {result.stderr[:300]}")
