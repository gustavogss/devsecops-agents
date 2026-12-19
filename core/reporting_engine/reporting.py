"""Reporting Engine: relatórios JSON, Markdown e SARIF 2.1.0."""

from __future__ import annotations

import json
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from core.models import AgentResult, Finding, GateDecision, Severity
from core.security import safe_join

_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "none",
}


def build_report(
    results: list[AgentResult], gate: GateDecision | None = None
) -> dict[str, Any]:
    findings = [f for r in results for f in r.findings]
    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "summary": {
            "agents": len(results),
            "findings": len(findings),
            "by_severity": dict(Counter(f.severity.value for f in findings)),
            "by_classification": dict(Counter(f.classification.value for f in findings)),
            "by_status": dict(Counter(r.status.value for r in results)),
        },
        "gate": gate.model_dump(mode="json") if gate else None,
        "results": [r.model_dump(mode="json") for r in results],
    }


def to_json(results: list[AgentResult], gate: GateDecision | None = None) -> str:
    return json.dumps(build_report(results, gate), indent=2, ensure_ascii=False)


def to_markdown(results: list[AgentResult], gate: GateDecision | None = None) -> str:
    report = build_report(results, gate)
    lines = [
        "# Relatório DevSecOps — Segurança e Observabilidade",
        "",
        f"Gerado em: {report['generated_at']}",
        "",
        "## Resumo",
        "",
        f"- Agentes executados: {report['summary']['agents']}",
        f"- Achados: {report['summary']['findings']}",
        f"- Por severidade: {report['summary']['by_severity']}",
        f"- Por classificação: {report['summary']['by_classification']}",
        f"- Por status: {report['summary']['by_status']}",
        "",
    ]
    if gate is not None:
        lines += [
            "## Quality Gate",
            "",
            f"- Policy: `{gate.policy_name}`",
            f"- Resultado: **{'APROVADO' if gate.passed else 'BLOQUEADO'}**",
        ]
        lines += [f"- {reason}" for reason in gate.reasons]
        lines.append("")
    lines += ["## Agentes", ""]
    for result in results:
        lines.append(f"### {result.agent_id} — {result.status.value}")
        lines.append("")
        lines.append(result.summary or "(sem resumo)")
        lines.append("")
        if result.findings:
            lines.append("| Severidade | Título | Local | Classificação |")
            lines.append("|---|---|---|---|")
            for finding in result.findings:
                location = finding.file_path or "-"
                if finding.line_start:
                    location += f":{finding.line_start}"
                title = finding.title.replace("|", "\\|")
                lines.append(
                    f"| {finding.severity.value} | {title} | {location} "
                    f"| {finding.classification.value} |"
                )
            lines.append("")
        if result.recommendations:
            lines.append("Recomendações:")
            lines += [f"- {item}" for item in result.recommendations]
            lines.append("")
    return "\n".join(lines)


def to_sarif(results: list[AgentResult]) -> str:
    """SARIF 2.1.0 para integração com GitHub Code Scanning e similares."""
    findings: list[Finding] = [f for r in results for f in r.findings]
    rules: dict[str, dict[str, Any]] = {}
    sarif_results: list[dict[str, Any]] = []
    for finding in findings:
        rule_id = finding.rule_id or f"{finding.tool}/{finding.agent}"
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": rule_id.replace("/", "-").replace(" ", "-"),
                "shortDescription": {"text": finding.title[:200]},
                "fullDescription": {"text": (finding.description or finding.title)[:1000]},
                "help": {"text": finding.recommendation or "Consulte a documentação da regra."},
                "properties": {
                    "tags": ["security", finding.tool]
                    + ([finding.cwe] if finding.cwe else []),
                    "precision": "medium",
                },
            }
        location: dict[str, Any] = {
            "physicalLocation": {
                "artifactLocation": {"uri": finding.file_path or "unknown"},
            }
        }
        if finding.line_start:
            location["physicalLocation"]["region"] = {
                "startLine": finding.line_start,
                "endLine": finding.line_end or finding.line_start,
            }
        sarif_results.append(
            {
                "ruleId": rule_id,
                "level": _SARIF_LEVEL[finding.severity],
                "message": {"text": finding.title},
                "locations": [location],
                "partialFingerprints": {"devsecopsFingerprint": finding.fingerprint},
                "properties": {
                    "severity": finding.severity.value,
                    "classification": finding.classification.value,
                    "agent": finding.agent,
                    "cwe": finding.cwe,
                    "cve": finding.cve,
                    "cvss": finding.cvss,
                },
            }
        )
    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "devsecops-agents",
                        "informationUri": "https://example.invalid/devsecops-agents",
                        "rules": list(rules.values()),
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(document, indent=2, ensure_ascii=False)


def write_reports(
    results: list[AgentResult],
    output_dir: Path,
    gate: GateDecision | None = None,
    *,
    basename: str = "devsecops-report",
) -> dict[str, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    files = {
        "json": safe_join(output_dir, f"{basename}.json"),
        "markdown": safe_join(output_dir, f"{basename}.md"),
        "sarif": safe_join(output_dir, f"{basename}.sarif"),
    }
    files["json"].write_text(to_json(results, gate), encoding="utf-8")
    files["markdown"].write_text(to_markdown(results, gate), encoding="utf-8")
    files["sarif"].write_text(to_sarif(results), encoding="utf-8")
    return files
