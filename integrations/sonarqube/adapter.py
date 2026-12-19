"""Adaptador SonarQube Community Build (LGPL-3.0; analisadores SSALv1)."""

from __future__ import annotations

from typing import Any

from core.models import Finding, IntegrationConfig
from integrations.base import (
    AdapterResult,
    ToolUnavailable,
    http_get_json,
    make_finding,
    normalize_severity,
    require_endpoint,
)

_SEVERITY_MAP = {
    "BLOCKER": "CRITICAL",
    "CRITICAL": "HIGH",
    "MAJOR": "MEDIUM",
    "MINOR": "LOW",
    "INFO": "INFO",
}


def parse_sonarqube_issues(data: dict[str, Any], *, agent: str = "sast") -> list[Finding]:
    findings: list[Finding] = []
    for issue in data.get("issues", []):
        component = issue.get("component", "")
        file_path = component.split(":", 1)[1] if ":" in component else component or None
        findings.append(
            make_finding(
                agent=agent,
                tool="sonarqube",
                title=issue.get("message", "Issue SonarQube"),
                severity=normalize_severity(
                    _SEVERITY_MAP.get(issue.get("severity", ""), "MEDIUM")
                ),
                rule_id=issue.get("rule", ""),
                file_path=file_path,
                line_start=issue.get("line"),
                evidence=f"tipo={issue.get('type', '?')} status={issue.get('status', '?')}",
                recommendation="Corrija a issue no SonarQube ou registre justificativa formal.",
            )
        )
    return findings


def fetch_sonarqube_issues(config: IntegrationConfig) -> AdapterResult:
    endpoint = require_endpoint(config, "sonarqube")
    project_key = config.options.get("project_key")
    if not project_key:
        raise ToolUnavailable("sonarqube: defina options.project_key")
    data = http_get_json(
        f"{endpoint}/api/issues/search",
        config=config,
        params={
            "componentKeys": str(project_key),
            "resolved": "false",
            "ps": "500",
        },
    )
    return AdapterResult(tool="sonarqube", findings=parse_sonarqube_issues(data))


def fetch_quality_gate(config: IntegrationConfig) -> dict[str, Any]:
    endpoint = require_endpoint(config, "sonarqube")
    project_key = config.options.get("project_key")
    if not project_key:
        raise ToolUnavailable("sonarqube: defina options.project_key")
    data = http_get_json(
        f"{endpoint}/api/qualitygates/project_status",
        config=config,
        params={"projectKey": str(project_key)},
    )
    return data.get("projectStatus", {})
