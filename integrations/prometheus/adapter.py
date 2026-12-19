"""Adaptador Prometheus (Apache-2.0): consultas instantâneas e de intervalo."""

from __future__ import annotations

from typing import Any

from core.models import IntegrationConfig
from integrations.base import IntegrationError, http_get_json, require_endpoint


def parse_prometheus_vector(data: dict[str, Any]) -> list[dict[str, Any]]:
    """Normaliza o resultado vetorial da API /api/v1/query."""
    if data.get("status") != "success":
        raise IntegrationError(f"Prometheus retornou erro: {data.get('error', 'desconhecido')}")
    samples: list[dict[str, Any]] = []
    for item in (data.get("data") or {}).get("result", []):
        value = item.get("value") or [None, None]
        try:
            numeric = float(value[1])
        except (TypeError, ValueError, IndexError):
            continue
        samples.append({"labels": item.get("metric", {}), "value": numeric})
    return samples


class PrometheusClient:
    def __init__(self, config: IntegrationConfig, endpoint: str | None = None):
        self.config = config
        self.endpoint = endpoint or require_endpoint(config, "prometheus")

    def query(self, promql: str) -> list[dict[str, Any]]:
        data = http_get_json(
            f"{self.endpoint}/api/v1/query", config=self.config, params={"query": promql}
        )
        return parse_prometheus_vector(data)

    def scalar(self, promql: str, default: float | None = None) -> float | None:
        samples = self.query(promql)
        if not samples:
            return default
        return sum(s["value"] for s in samples) / len(samples)

    def targets_up_ratio(self) -> float | None:
        samples = self.query("up")
        if not samples:
            return None
        return sum(s["value"] for s in samples) / len(samples)
