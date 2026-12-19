"""Adaptador Jaeger (Apache-2.0): serviços e traces distribuídos."""

from __future__ import annotations

from typing import Any

from core.models import IntegrationConfig
from integrations.base import http_get_json, require_endpoint


def parse_jaeger_traces(data: dict[str, Any]) -> list[dict[str, Any]]:
    traces: list[dict[str, Any]] = []
    for trace in data.get("data", []):
        spans = trace.get("spans", [])
        duration_us = max((s.get("duration", 0) for s in spans), default=0)
        errors = 0
        for span in spans:
            for tag in span.get("tags", []):
                if tag.get("key") == "error" and tag.get("value") in (True, "true"):
                    errors += 1
        traces.append(
            {
                "trace_id": trace.get("traceID", ""),
                "spans": len(spans),
                "duration_seconds": duration_us / 1_000_000,
                "error_spans": errors,
            }
        )
    return traces


class JaegerClient:
    def __init__(self, config: IntegrationConfig, endpoint: str | None = None):
        self.config = config
        self.endpoint = endpoint or require_endpoint(config, "jaeger")

    def services(self) -> list[str]:
        data = http_get_json(f"{self.endpoint}/api/services", config=self.config)
        return list(data.get("data") or [])

    def traces(self, service: str, *, limit: int = 50) -> list[dict[str, Any]]:
        data = http_get_json(
            f"{self.endpoint}/api/traces",
            config=self.config,
            params={"service": service, "limit": str(limit)},
        )
        return parse_jaeger_traces(data)
