"""Contratos de dados (Pydantic) compartilhados por todos os agentes.

Estes modelos são a fronteira de confiança do framework: toda entrada
externa (configuração, relatórios de scanners, requisições da API) é
validada aqui antes de ser processada.
"""

from __future__ import annotations

import hashlib
import re
import uuid
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from core.security import sanitize_text

_CWE_RE = re.compile(r"^CWE-\d+$")
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_ENV_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
_SECRET_KEY_RE = re.compile(r"(token|password|passwd|secret|api[_-]?key|private)", re.IGNORECASE)


class Severity(StrEnum):
    """Severidade normalizada de um achado."""

    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        return {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}[self.value]

    @classmethod
    def from_cvss(cls, score: float | None) -> Severity:
        if score is None:
            return cls.MEDIUM
        if score >= 9.0:
            return cls.CRITICAL
        if score >= 7.0:
            return cls.HIGH
        if score >= 4.0:
            return cls.MEDIUM
        if score > 0:
            return cls.LOW
        return cls.INFO


class Classification(StrEnum):
    """Classificação de triagem de um achado."""

    CONFIRMED = "CONFIRMED"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    NEEDS_REVIEW = "NEEDS_REVIEW"
    DUPLICATE = "DUPLICATE"
    ACCEPTED_RISK = "ACCEPTED_RISK"
    FIXED = "FIXED"


class AgentStatus(StrEnum):
    """Resultado de execução de um agente.

    SKIPPED é explícito: ferramenta ausente ou integração não configurada
    nunca é reportada como sucesso.
    """

    SUCCESS = "SUCCESS"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"
    SKIPPED = "SKIPPED"
    BLOCKED = "BLOCKED"


class Finding(BaseModel):
    """Achado normalizado de segurança ou observabilidade."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(default_factory=lambda: uuid.uuid4().hex[:16])
    title: str = Field(min_length=1, max_length=300)
    description: str = Field(default="", max_length=5000)
    severity: Severity = Severity.MEDIUM
    agent: str = Field(min_length=1, max_length=100)
    tool: str = Field(default="builtin", max_length=100)
    rule_id: str = Field(default="", max_length=200)
    cwe: str | None = None
    cve: str | None = None
    cvss: float | None = Field(default=None, ge=0.0, le=10.0)
    file_path: str | None = Field(default=None, max_length=1000)
    line_start: int | None = Field(default=None, ge=1)
    line_end: int | None = Field(default=None, ge=1)
    evidence: str = Field(default="", max_length=2000)
    classification: Classification = Classification.NEEDS_REVIEW
    justification: str = Field(default="", max_length=2000)
    duplicate_of: str | None = None
    recommendation: str = Field(default="", max_length=3000)
    references: list[str] = Field(default_factory=list, max_length=20)
    fingerprint: str = ""

    @field_validator("cwe")
    @classmethod
    def _validate_cwe(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip().upper()
        if not normalized.startswith("CWE-"):
            normalized = f"CWE-{normalized}"
        if not _CWE_RE.match(normalized):
            raise ValueError(f"CWE inválido: {value!r}")
        return normalized

    @field_validator("cve")
    @classmethod
    def _validate_cve(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip().upper()
        if not _CVE_RE.match(normalized):
            raise ValueError(f"CVE inválido: {value!r}")
        return normalized

    @field_validator("evidence", "description", "justification")
    @classmethod
    def _sanitize(cls, value: str) -> str:
        return sanitize_text(value)

    @field_validator("file_path")
    @classmethod
    def _validate_path(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if "\x00" in value or value.startswith(("http://", "https://")):
            raise ValueError("file_path deve ser um caminho local")
        return value

    @model_validator(mode="after")
    def _fill_fingerprint(self) -> Finding:
        if not self.fingerprint:
            basis = "|".join(
                [
                    self.tool,
                    self.rule_id or self.title,
                    self.file_path or "",
                    str(self.line_start or ""),
                    self.cwe or "",
                    self.cve or "",
                ]
            )
            self.fingerprint = hashlib.sha256(basis.encode("utf-8")).hexdigest()[:24]
        if self.line_end is not None and self.line_start is not None:
            if self.line_end < self.line_start:
                raise ValueError("line_end não pode ser menor que line_start")
        return self


class AgentResult(BaseModel):
    """Resultado padronizado da execução de um agente."""

    model_config = ConfigDict(extra="forbid")

    agent_id: str
    status: AgentStatus
    summary: str = Field(default="", max_length=2000)
    findings: list[Finding] = Field(default_factory=list)
    metrics: dict[str, float] = Field(default_factory=dict)
    evidence_paths: list[str] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    started_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    finished_at: datetime | None = None
    duration_seconds: float = Field(default=0.0, ge=0.0)
    error: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("error", "summary")
    @classmethod
    def _sanitize(cls, value: str | None) -> str | None:
        return sanitize_text(value) if value else value

    @property
    def blocking_findings(self) -> list[Finding]:
        return [
            f
            for f in self.findings
            if f.severity.rank >= Severity.HIGH.rank
            and f.classification
            in (Classification.CONFIRMED, Classification.NEEDS_REVIEW)
        ]


class IntegrationConfig(BaseModel):
    """Configuração de uma integração externa (ativável/desativável)."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    endpoint: str | None = None
    token_env: str | None = None
    options: dict[str, Any] = Field(default_factory=dict)

    @field_validator("endpoint")
    @classmethod
    def _validate_endpoint(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not value.startswith(("http://", "https://")):
            raise ValueError("endpoint deve começar com http:// ou https://")
        if "@" in value.split("://", 1)[1].split("/", 1)[0]:
            raise ValueError("endpoint não pode conter credenciais embutidas")
        return value.rstrip("/")

    @field_validator("token_env")
    @classmethod
    def _validate_token_env(cls, value: str | None) -> str | None:
        if value is not None and not _ENV_NAME_RE.match(value):
            raise ValueError("token_env deve ser o NOME de uma variável de ambiente")
        return value

    @field_validator("options")
    @classmethod
    def _reject_secrets(cls, value: dict[str, Any]) -> dict[str, Any]:
        for key in value:
            if _SECRET_KEY_RE.search(key):
                raise ValueError(
                    f"options.{key}: segredos não vão na configuração; "
                    "use token_env apontando para variável de ambiente/CI secret"
                )
        return value


class PolicyConfig(BaseModel):
    """Critérios determinísticos do quality gate (a IA não os altera)."""

    model_config = ConfigDict(extra="forbid")

    name: str = "default"
    block_severities: list[Severity] = Field(
        default_factory=lambda: [Severity.CRITICAL, Severity.HIGH]
    )
    block_classifications: list[Classification] = Field(
        default_factory=lambda: [Classification.CONFIRMED, Classification.NEEDS_REVIEW]
    )
    require_false_positive_justification: bool = True
    accepted_risk_requires_approval: bool = True
    max_cvss: float | None = Field(default=None, ge=0.0, le=10.0)
    max_findings_by_severity: dict[str, int] = Field(default_factory=dict)


class ObservabilityConfig(BaseModel):
    """Endpoints e limiares de observabilidade."""

    model_config = ConfigDict(extra="forbid")

    prometheus_url: str | None = None
    loki_url: str | None = None
    jaeger_url: str | None = None
    alertmanager_url: str | None = None
    grafana_url: str | None = None
    health_urls: list[str] = Field(default_factory=list)
    latency_p95_threshold_seconds: float = Field(default=1.0, gt=0)
    error_rate_threshold: float = Field(default=0.05, ge=0, le=1)
    cpu_threshold: float = Field(default=0.85, ge=0, le=1)
    memory_threshold: float = Field(default=0.85, ge=0, le=1)

    @field_validator(
        "prometheus_url", "loki_url", "jaeger_url", "alertmanager_url", "grafana_url"
    )
    @classmethod
    def _validate_url(cls, value: str | None) -> str | None:
        if value is not None and not value.startswith(("http://", "https://")):
            raise ValueError("URL de observabilidade deve ser http(s)")
        return value.rstrip("/") if value else None

    @field_validator("health_urls")
    @classmethod
    def _validate_health(cls, value: list[str]) -> list[str]:
        for url in value:
            if not url.startswith(("http://", "https://")):
                raise ValueError(f"health URL inválida: {url!r}")
        return value


class ProjectConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(default="projeto-alvo", min_length=1, max_length=120)
    target_path: str = "."
    environment: str = Field(default="development", pattern=r"^[a-z0-9_-]+$")


class AppConfig(BaseModel):
    """Configuração completa e validada do módulo."""

    model_config = ConfigDict(extra="forbid")

    project: ProjectConfig = Field(default_factory=ProjectConfig)
    integrations: dict[str, IntegrationConfig] = Field(default_factory=dict)
    enabled_agents: list[str] = Field(default_factory=list)
    disabled_agents: list[str] = Field(default_factory=list)
    policy: PolicyConfig = Field(default_factory=PolicyConfig)
    observability: ObservabilityConfig = Field(default_factory=ObservabilityConfig)
    timeout_seconds: float = Field(default=300.0, gt=0, le=3600)
    output_dir: str = "reports"
    authorized_targets: list[str] = Field(default_factory=list)

    def integration(self, name: str) -> IntegrationConfig:
        return self.integrations.get(name, IntegrationConfig())

    def is_agent_enabled(self, agent_id: str) -> bool:
        if agent_id in self.disabled_agents:
            return False
        if self.enabled_agents:
            return agent_id in self.enabled_agents
        return True


class ExecutionContext(BaseModel):
    """Contexto compartilhado entre agentes de uma mesma execução."""

    model_config = ConfigDict(extra="forbid", arbitrary_types_allowed=True)

    run_id: str = Field(default_factory=lambda: uuid.uuid4().hex[:12])
    target_path: Path = Path(".")
    config: AppConfig = Field(default_factory=AppConfig)
    environment: str = "development"
    findings: list[Finding] = Field(default_factory=list)
    results: list[AgentResult] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
    output_dir: Path = Path("reports")

    def add_result(self, result: AgentResult) -> None:
        self.results.append(result)
        known = {f.id for f in self.findings}
        for finding in result.findings:
            if finding.id not in known:
                self.findings.append(finding)
                known.add(finding.id)


class AgentMetadata(BaseModel):
    """Identidade e contrato declarativo de um agente."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(pattern=r"^[a-z0-9_-]+$")
    name: str
    group: str = Field(pattern=r"^(security|observability)$")
    objective: str
    responsibilities: list[str] = Field(default_factory=list)
    limits: list[str] = Field(default_factory=list)
    inputs: list[str] = Field(default_factory=list)
    outputs: list[str] = Field(default_factory=list)
    tools: list[str] = Field(default_factory=list)
    dependencies: list[str] = Field(default_factory=list)


class GateDecision(BaseModel):
    """Decisão determinística do Policy Engine."""

    model_config = ConfigDict(extra="forbid")

    passed: bool
    policy_name: str
    blocking_finding_ids: list[str] = Field(default_factory=list)
    reasons: list[str] = Field(default_factory=list)
    counts_by_severity: dict[str, int] = Field(default_factory=dict)
    counts_by_classification: dict[str, int] = Field(default_factory=dict)
    evaluated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class ExceptionRecord(BaseModel):
    """Exceção formal (risco aceito) com aprovação humana rastreável."""

    model_config = ConfigDict(extra="forbid")

    finding_fingerprint: str
    justification: str = Field(min_length=10, max_length=2000)
    approved_by: str = Field(min_length=1, max_length=120)
    approval_reference: str = Field(min_length=1, max_length=200)
    expires_at: datetime | None = None

    def is_valid(self, now: datetime | None = None) -> bool:
        now = now or datetime.now(UTC)
        return self.expires_at is None or self.expires_at > now
