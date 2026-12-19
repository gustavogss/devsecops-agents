"""Utilitários compartilhados pelos agentes (coleta via adaptadores, HTTP)."""

from __future__ import annotations

import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field

from core.base import BaseAgent
from core.models import AgentResult, Finding
from integrations.base import AdapterResult, IntegrationError, ToolUnavailable


@dataclass
class Collection:
    """Resultado agregado de vários adaptadores."""

    findings: list[Finding] = field(default_factory=list)
    metrics: dict[str, float] = field(default_factory=dict)
    succeeded: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    failed: list[str] = field(default_factory=list)


def collect(
    attempts: list[tuple[str, Callable[[], AdapterResult]]],
) -> Collection:
    """Executa adaptadores isolando ausência (SKIPPED) de falha (PARTIAL)."""
    outcome = Collection()
    for name, attempt in attempts:
        try:
            result = attempt()
        except ToolUnavailable as exc:
            outcome.skipped.append(f"{name}: {exc}")
            continue
        except IntegrationError as exc:
            outcome.failed.append(f"{name}: {exc}")
            continue
        outcome.succeeded.append(name)
        outcome.findings.extend(result.findings)
        outcome.metrics.update(result.metrics)
    return outcome


def result_from_collection(
    agent: BaseAgent, collection: Collection, *, label: str
) -> AgentResult:
    """Converte a coleta em AgentResult honesto quanto a SKIPPED/PARTIAL."""
    if not collection.succeeded and not collection.failed:
        reasons = "; ".join(collection.skipped) or "nenhuma integração habilitada"
        return agent.skipped(f"{label}: nenhuma ferramenta executada ({reasons})")
    summary = (
        f"{label}: ferramentas executadas={collection.succeeded or 'nenhuma'}; "
        f"achados={len(collection.findings)}"
    )
    if collection.skipped:
        summary += f"; ignoradas={collection.skipped}"
    if collection.failed:
        return agent.partial(
            summary + f"; falhas={collection.failed}",
            findings=collection.findings,
            metrics=collection.metrics,
            error="; ".join(collection.failed),
        )
    if collection.skipped:
        return agent.partial(
            summary, findings=collection.findings, metrics=collection.metrics
        )
    return agent.success(summary, findings=collection.findings, metrics=collection.metrics)


def http_probe(url: str, *, timeout_seconds: float = 10.0) -> tuple[int, float, str]:
    """GET simples devolvendo (status, latência, erro). Sem seguir para file://."""
    if not url.startswith(("http://", "https://")):
        return 0, 0.0, "URL inválida"
    request = urllib.request.Request(  # noqa: S310 - esquema validado acima
        url, headers={"User-Agent": "devsecops-agents/0.1"}, method="GET"
    )
    started = time.monotonic()
    try:
        with urllib.request.urlopen(request, timeout=timeout_seconds) as response:  # noqa: S310 - esquema http(s) validado # nosec B310
            response.read(4096)
            return int(response.status), time.monotonic() - started, ""
    except urllib.error.HTTPError as exc:
        return int(exc.code), time.monotonic() - started, f"HTTP {exc.code}"
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return 0, time.monotonic() - started, str(exc)
