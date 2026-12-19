"""Adaptador DefectDojo (BSD-3-Clause): exportação/importação de achados."""

from __future__ import annotations

from typing import Any

from core.models import Finding, IntegrationConfig
from integrations.base import http_post_json, require_endpoint


def build_import_payload(
    findings: list[Finding], *, product_name: str, engagement_name: str
) -> dict[str, Any]:
    """Payload no formato Generic Findings Import do DefectDojo."""
    return {
        "product_name": product_name,
        "engagement_name": engagement_name,
        "scan_type": "Generic Findings Import",
        "findings": [
            {
                "title": f.title,
                "description": f.description or f.title,
                "severity": f.severity.value.capitalize(),
                "cwe": int(f.cwe.split("-")[1]) if f.cwe else None,
                "file_path": f.file_path,
                "line": f.line_start,
                "unique_id_from_tool": f.fingerprint,
                "vuln_id_from_tool": f.rule_id or f.id,
                "mitigation": f.recommendation,
                "active": f.classification.value not in ("FIXED", "FALSE_POSITIVE"),
                "verified": f.classification.value == "CONFIRMED",
                "false_p": f.classification.value == "FALSE_POSITIVE",
            }
            for f in findings
        ],
    }


def push_findings(
    config: IntegrationConfig,
    findings: list[Finding],
    *,
    product_name: str,
    engagement_name: str,
) -> dict[str, Any]:
    """Envia achados ao DefectDojo (requer endpoint + token via ambiente)."""
    endpoint = require_endpoint(config, "defectdojo")
    payload = build_import_payload(
        findings, product_name=product_name, engagement_name=engagement_name
    )
    return http_post_json(f"{endpoint}/api/v2/import-scan/", payload, config=config)
