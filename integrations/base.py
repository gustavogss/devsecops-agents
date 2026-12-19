"""Base dos adaptadores: resultado padronizado, HTTP seguro e parsers utilitários."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from core.config import resolve_token
from core.models import Finding, IntegrationConfig, Severity
from core.security import CommandResult, CommandRunner, sanitize_text


class IntegrationError(Exception):
    """Falha de integração (rede, formato inesperado, API)."""


class ToolUnavailable(IntegrationError):
    """Ferramenta ausente ou integração não configurada → SKIPPED honesto."""


@dataclass
class AdapterResult:
    tool: str
    findings: list[Finding] = field(default_factory=list)
    raw: str = ""
    metrics: dict[str, float] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)


_SEVERITY_ALIASES = {
    "critical": Severity.CRITICAL,
    "crit": Severity.CRITICAL,
    "high": Severity.HIGH,
    "error": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "moderate": Severity.MEDIUM,
    "warning": Severity.MEDIUM,
    "warn": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
    "informational": Severity.INFO,
    "note": Severity.INFO,
    "unknown": Severity.MEDIUM,
}


def normalize_severity(value: Any, default: Severity = Severity.MEDIUM) -> Severity:
    if isinstance(value, Severity):
        return value
    if isinstance(value, (int, float)):
        return Severity.from_cvss(float(value))
    return _SEVERITY_ALIASES.get(str(value).strip().lower(), default)


def make_finding(
    *,
    agent: str,
    tool: str,
    title: str,
    severity: Severity = Severity.MEDIUM,
    **kwargs: Any,
) -> Finding:
    kwargs.setdefault("evidence", sanitize_text(str(kwargs.get("evidence", ""))))
    return Finding(title=title[:300], severity=severity, agent=agent, tool=tool, **kwargs)


def run_tool(
    argv: list[str],
    *,
    cwd: Path | None = None,
    timeout_seconds: float = 300.0,
    ok_returncodes: tuple[int, ...] = (0, 1),
) -> CommandResult:
    """Executa a ferramenta via allowlist; ausência vira ToolUnavailable."""
    binary = Path(argv[0]).name
    if not CommandRunner.available(binary):
        raise ToolUnavailable(f"Ferramenta não instalada no ambiente: {binary}")
    result = CommandRunner(timeout_seconds=timeout_seconds).run(argv, cwd=cwd)
    if result.timed_out:
        raise IntegrationError(f"{binary} excedeu o timeout")
    if result.returncode not in ok_returncodes:
        raise IntegrationError(
            f"{binary} falhou (código {result.returncode}): {result.stderr[:500]}"
        )
    return result


def http_get_json(
    url: str,
    *,
    config: IntegrationConfig | None = None,
    params: dict[str, str] | None = None,
    headers: dict[str, str] | None = None,
    timeout_seconds: float = 30.0,
    max_bytes: int = 5_000_000,
) -> Any:
    return _http_json(
        "GET", url, config=config, params=params, headers=headers,
        timeout_seconds=timeout_seconds, max_bytes=max_bytes,
    )


def http_post_json(
    url: str,
    payload: dict[str, Any],
    *,
    config: IntegrationConfig | None = None,
    headers: dict[str, str] | None = None,
    timeout_seconds: float = 30.0,
) -> Any:
    return _http_json(
        "POST", url, config=config, payload=payload, headers=headers,
        timeout_seconds=timeout_seconds,
    )


def _http_json(
    method: str,
    url: str,
    *,
    config: IntegrationConfig | None,
    params: dict[str, str] | None = None,
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout_seconds: float,
    max_bytes: int = 5_000_000,
) -> Any:
    if not url.startswith(("http://", "https://")):
        raise IntegrationError(f"URL inválida: {url!r}")
    if params:
        url = f"{url}?{urllib.parse.urlencode(params)}"
    request_headers = {"Accept": "application/json", "User-Agent": "devsecops-agents/0.1"}
    token = resolve_token(config.token_env) if config else None
    if token:
        request_headers["Authorization"] = f"Bearer {token}"
    if headers:
        request_headers.update(headers)
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        request_headers["Content-Type"] = "application/json"
    request = urllib.request.Request(  # noqa: S310 - esquema validado acima
        url, data=data, headers=request_headers, method=method
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout_seconds) as response:  # noqa: S310 - esquema http(s) validado # nosec B310
            body = response.read(max_bytes + 1)
    except urllib.error.HTTPError as exc:
        raise IntegrationError(f"HTTP {exc.code} em {url.split('?')[0]}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise IntegrationError(f"Falha de rede ao acessar {url.split('?')[0]}: {exc}") from exc
    if len(body) > max_bytes:
        raise IntegrationError("Resposta excedeu o tamanho máximo permitido")
    if not body:
        return {}
    try:
        return json.loads(body.decode("utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        raise IntegrationError("Resposta não é JSON válido") from exc


def require_endpoint(config: IntegrationConfig, name: str) -> str:
    if not config.enabled:
        raise ToolUnavailable(f"Integração {name} desabilitada na configuração")
    if not config.endpoint:
        raise ToolUnavailable(f"Integração {name} sem endpoint configurado")
    return config.endpoint
