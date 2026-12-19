"""Adaptador OWASP ZAP (Apache-2.0): DAST via API, somente alvo autorizado."""

from __future__ import annotations

from typing import Any

from core.config import resolve_token
from core.models import Finding, IntegrationConfig
from integrations.base import (
    AdapterResult,
    ToolUnavailable,
    http_get_json,
    make_finding,
    normalize_severity,
    require_endpoint,
)

_RISK_MAP = {"High": "HIGH", "Medium": "MEDIUM", "Low": "LOW", "Informational": "INFO"}


def parse_zap_alerts(data: dict[str, Any], *, agent: str = "dast") -> list[Finding]:
    findings: list[Finding] = []
    for alert in data.get("alerts", []):
        cwe = alert.get("cweid")
        findings.append(
            make_finding(
                agent=agent,
                tool="zap",
                title=alert.get("alert") or alert.get("name", "Alerta ZAP"),
                severity=normalize_severity(_RISK_MAP.get(alert.get("risk", ""), "MEDIUM")),
                rule_id=str(alert.get("pluginId", "")),
                cwe=f"CWE-{cwe}" if cwe and str(cwe) != "-1" else None,
                description=(alert.get("description") or "")[:2000],
                evidence=(alert.get("evidence") or alert.get("url") or "")[:500],
                recommendation=(alert.get("solution") or "")[:2000],
                references=[r for r in (alert.get("reference") or "").split("\n") if r][:5],
            )
        )
    return findings


class ZapClient:
    """Cliente da API do ZAP. Scans ativos exigem autorização explícita."""

    def __init__(self, config: IntegrationConfig):
        self.config = config
        self.endpoint = require_endpoint(config, "zap")
        self._api_key = resolve_token(config.token_env) if config.token_env else None

    def _get(self, path: str, params: dict[str, str] | None = None) -> Any:
        headers = {"X-ZAP-API-Key": self._api_key} if self._api_key else None
        return http_get_json(
            f"{self.endpoint}{path}", config=None, params=params, headers=headers
        )

    def version(self) -> str:
        data = self._get("/JSON/core/view/version/")
        return str(data.get("version", ""))

    def alerts(self, base_url: str) -> AdapterResult:
        data = self._get("/JSON/core/view/alerts/", {"baseurl": base_url})
        return AdapterResult(tool="zap", findings=parse_zap_alerts(data))

    def spider(self, url: str) -> str:
        data = self._get("/JSON/spider/action/scan/", {"url": url, "recurse": "true"})
        return str(data.get("scan", ""))

    def active_scan(self, url: str) -> str:
        data = self._get("/JSON/ascan/action/scan/", {"url": url, "recurse": "true"})
        return str(data.get("scan", ""))

    def scan_status(self, kind: str, scan_id: str) -> int:
        if kind not in ("spider", "ascan"):
            raise ValueError("kind deve ser spider ou ascan")
        data = self._get(f"/JSON/{kind}/view/status/", {"scanId": scan_id})
        return int(data.get("status", 0))


def run_zap(config: IntegrationConfig, target_url: str) -> AdapterResult:
    if not config.enabled:
        raise ToolUnavailable("Integração zap desabilitada na configuração")
    return ZapClient(config).alerts(target_url)
