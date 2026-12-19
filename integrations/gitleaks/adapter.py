"""Adaptador Gitleaks (MIT): detecção de segredos. Valores nunca são expostos."""

from __future__ import annotations

import json
import tempfile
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


def parse_gitleaks_json(data: list[dict[str, Any]], *, agent: str = "secrets") -> list[Finding]:
    findings: list[Finding] = []
    for item in data:
        findings.append(
            make_finding(
                agent=agent,
                tool="gitleaks",
                title=f"Segredo exposto: {item.get('Description') or item.get('RuleID', 'regra')}",
                severity=Severity.CRITICAL,
                rule_id=item.get("RuleID", ""),
                cwe="CWE-798",
                file_path=item.get("File"),
                line_start=item.get("StartLine"),
                line_end=item.get("EndLine"),
                evidence="[valor redigido pelo adaptador]",
                recommendation=(
                    "Revogue/rotacione a credencial imediatamente, remova do código e "
                    "do histórico do Git e mova para CI secret/cofre."
                ),
            )
        )
    return findings


def run_gitleaks(
    target: Path, config: IntegrationConfig, *, timeout_seconds: float = 300.0
) -> AdapterResult:
    if not config.enabled:
        raise ToolUnavailable("Integração gitleaks desabilitada na configuração")
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "gitleaks.json"
        run_tool(
            [
                "gitleaks", "detect",
                "--source", str(target),
                "--report-format", "json",
                "--report-path", str(report),
                "--redact",
                "--no-banner",
            ],
            timeout_seconds=timeout_seconds,
            ok_returncodes=(0, 1),
        )
        if not report.is_file():
            return AdapterResult(tool="gitleaks", findings=[], raw="[]")
        try:
            data = json.loads(report.read_text(encoding="utf-8") or "[]")
        except json.JSONDecodeError as exc:
            raise IntegrationError("Relatório do Gitleaks não é JSON válido") from exc
    return AdapterResult(tool="gitleaks", findings=parse_gitleaks_json(data), raw="[]")
