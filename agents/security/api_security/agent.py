"""API Security Agent: análise de OpenAPI (OWASP API Security Top 10)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from core.base import BaseAgent
from core.models import AgentMetadata, AgentResult, ExecutionContext, Finding, Severity

_HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")
_SENSITIVE_HINTS = ("password", "token", "secret", "cpf", "credit_card", "api_key")


def analyze_openapi(spec: dict[str, Any], *, agent_id: str = "api-security") -> list[Finding]:
    findings: list[Finding] = []

    def add(title: str, severity: Severity, rule: str, evidence: str, rec: str) -> None:
        findings.append(
            Finding(
                title=title, severity=severity, agent=agent_id, tool="openapi-analysis",
                rule_id=rule, evidence=evidence, recommendation=rec,
            )
        )

    for server in spec.get("servers", []) or []:
        url = str(server.get("url", ""))
        if url.startswith("http://"):
            add(
                "Servidor da API exposto via HTTP sem TLS", Severity.HIGH,
                "api-http-server", url, "Use HTTPS em todos os ambientes publicados.",
            )
    components = spec.get("components", {}) or {}
    schemes = components.get("securitySchemes", {}) or {}
    global_security = spec.get("security")
    if not schemes:
        add(
            "OpenAPI sem securitySchemes definidos", Severity.HIGH,
            "api-missing-auth-scheme", "components.securitySchemes ausente",
            "Defina autenticação (OAuth2/JWT/API key) e aplique às operações.",
        )
    paths = spec.get("paths", {}) or {}
    for path, operations in paths.items():
        if not isinstance(operations, dict):
            continue
        for method, operation in operations.items():
            if method.lower() not in _HTTP_METHODS or not isinstance(operation, dict):
                continue
            if not global_security and not operation.get("security"):
                add(
                    f"Operação sem autenticação: {method.upper()} {path}",
                    Severity.MEDIUM, "api-unauthenticated-operation",
                    f"{method.upper()} {path}",
                    "Exija autenticação/autorização ou documente a exceção pública.",
                )
            parameters = operation.get("parameters", []) or []
            for parameter in parameters:
                if not isinstance(parameter, dict):
                    continue
                name = str(parameter.get("name", "")).lower()
                if parameter.get("in") == "query" and any(h in name for h in _SENSITIVE_HINTS):
                    add(
                        f"Dado sensível em query string: {name}", Severity.HIGH,
                        "api-sensitive-query-param", f"{method.upper()} {path}?{name}=",
                        "Mova credenciais/dados sensíveis para headers/corpo via HTTPS.",
                    )
            responses = operation.get("responses", {}) or {}
            if not any(str(code).startswith("4") for code in responses):
                add(
                    f"Operação sem respostas de erro documentadas: {method.upper()} {path}",
                    Severity.LOW, "api-undocumented-errors", f"{method.upper()} {path}",
                    "Documente 400/401/403/404/429 sem vazar detalhes internos.",
                )
    return findings


def find_openapi_spec(target: Path, configured: str | None) -> Path | None:
    if configured:
        candidate = Path(configured)
        return candidate if candidate.is_file() else None
    for name in ("openapi.json", "openapi.yaml", "openapi.yml", "swagger.json"):
        for candidate in (target / name, target / "docs" / name, target / "api" / name):
            if candidate.is_file():
                return candidate
    return None


class ApiSecurityAgent(BaseAgent):
    metadata = AgentMetadata(
        id="api-security",
        name="API Security Agent",
        group="security",
        objective="Analisar autenticação, autorização e exposição das APIs.",
        responsibilities=[
            "Analisar a especificação OpenAPI contra o OWASP API Top 10",
            "Detectar operações sem autenticação e dados sensíveis expostos",
        ],
        limits=["Análise estática da especificação; DAST fica com o agente DAST"],
        inputs=["target_path (openapi.json/yaml)", "options.spec_path"],
        outputs=["Finding[] de API"],
        tools=["openapi-analysis"],
        dependencies=[],
    )

    def execute(self, context: ExecutionContext) -> AgentResult:
        configured = context.config.integration("api-security").options.get("spec_path")
        spec_path = find_openapi_spec(
            context.target_path, str(configured) if configured else None
        )
        if spec_path is None:
            return self.skipped(
                "API Security: nenhuma especificação OpenAPI encontrada "
                "(openapi.json/yaml ou options.spec_path)"
            )
        text = spec_path.read_text(encoding="utf-8", errors="replace")
        try:
            spec = json.loads(text) if spec_path.suffix == ".json" else yaml.safe_load(text)
        except (json.JSONDecodeError, yaml.YAMLError) as exc:
            return self.partial(
                "API Security: especificação ilegível", error=str(exc)
            )
        if not isinstance(spec, dict):
            return self.partial("API Security: especificação não é um objeto válido")
        findings = analyze_openapi(spec)
        for finding in findings:
            finding.file_path = spec_path.name
        return self.success(
            f"API Security: {spec_path.name} analisado, {len(findings)} achados",
            findings=findings,
        )
