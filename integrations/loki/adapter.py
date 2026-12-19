"""Adaptador Grafana Loki (AGPL-3.0): consulta de logs via LogQL."""

from __future__ import annotations

import re
from typing import Any

from core.models import IntegrationConfig
from integrations.base import IntegrationError, http_get_json, require_endpoint

_ERROR_RE = re.compile(r"(?i)\b(error|exception|fatal|panic|traceback)\b")


def parse_loki_streams(data: dict[str, Any]) -> list[dict[str, Any]]:
    if data.get("status") != "success":
        raise IntegrationError("Loki retornou erro")
    entries: list[dict[str, Any]] = []
    for stream in (data.get("data") or {}).get("result", []):
        labels = stream.get("stream", {})
        for timestamp, line in stream.get("values", []):
            entries.append({"labels": labels, "timestamp_ns": timestamp, "line": line})
    return entries


def count_error_lines(entries: list[dict[str, Any]]) -> int:
    return sum(1 for e in entries if _ERROR_RE.search(e.get("line", "")))


class LokiClient:
    def __init__(self, config: IntegrationConfig, endpoint: str | None = None):
        self.config = config
        self.endpoint = endpoint or require_endpoint(config, "loki")

    def query_range(self, logql: str, *, limit: int = 500) -> list[dict[str, Any]]:
        data = http_get_json(
            f"{self.endpoint}/loki/api/v1/query_range",
            config=self.config,
            params={"query": logql, "limit": str(limit), "direction": "backward"},
        )
        return parse_loki_streams(data)
