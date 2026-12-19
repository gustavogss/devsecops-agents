"""Adaptador Prometheus Alertmanager (Apache-2.0): alertas ativos."""

from __future__ import annotations

from typing import Any

from core.models import IntegrationConfig
from integrations.base import http_get_json, require_endpoint


def parse_alertmanager_alerts(data: list[dict[str, Any]]) -> list[dict[str, Any]]:
    alerts: list[dict[str, Any]] = []
    for item in data:
        labels = item.get("labels", {})
        alerts.append(
            {
                "name": labels.get("alertname", "?"),
                "severity": labels.get("severity", "warning"),
                "state": (item.get("status") or {}).get("state", "unknown"),
                "summary": (item.get("annotations") or {}).get("summary", ""),
                "starts_at": item.get("startsAt", ""),
            }
        )
    return alerts


class AlertmanagerClient:
    def __init__(self, config: IntegrationConfig, endpoint: str | None = None):
        self.config = config
        self.endpoint = endpoint or require_endpoint(config, "alertmanager")

    def alerts(self) -> list[dict[str, Any]]:
        data = http_get_json(f"{self.endpoint}/api/v2/alerts", config=self.config)
        return parse_alertmanager_alerts(data if isinstance(data, list) else [])

    def health(self) -> bool:
        data = http_get_json(f"{self.endpoint}/-/healthy", config=self.config)
        return bool(data)
