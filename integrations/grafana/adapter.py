"""Adaptador Grafana (AGPL-3.0): saúde, dashboards e regras de alerta."""

from __future__ import annotations

from typing import Any

from core.models import IntegrationConfig
from integrations.base import http_get_json, require_endpoint


class GrafanaClient:
    def __init__(self, config: IntegrationConfig, endpoint: str | None = None):
        self.config = config
        self.endpoint = endpoint or require_endpoint(config, "grafana")

    def health(self) -> dict[str, Any]:
        return http_get_json(f"{self.endpoint}/api/health", config=self.config)

    def dashboards(self) -> list[dict[str, Any]]:
        data = http_get_json(
            f"{self.endpoint}/api/search",
            config=self.config,
            params={"type": "dash-db"},
        )
        return data if isinstance(data, list) else []

    def alert_rules(self) -> list[dict[str, Any]]:
        data = http_get_json(
            f"{self.endpoint}/api/v1/provisioning/alert-rules", config=self.config
        )
        return data if isinstance(data, list) else []
