"""Contrato comum de todos os agentes."""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import UTC, datetime
from typing import Any

from core.models import (
    AgentMetadata,
    AgentResult,
    AgentStatus,
    ExecutionContext,
    Finding,
    Severity,
)


class BaseAgent(ABC):
    """Classe base: metadados declarativos + execução padronizada."""

    metadata: AgentMetadata

    @property
    def id(self) -> str:
        return self.metadata.id

    @abstractmethod
    def execute(self, context: ExecutionContext) -> AgentResult:
        """Executa o agente e devolve um AgentResult validado."""

    # -- helpers ---------------------------------------------------------
    def _result(
        self,
        status: AgentStatus,
        summary: str,
        *,
        findings: list[Finding] | None = None,
        metrics: dict[str, float] | None = None,
        recommendations: list[str] | None = None,
        error: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> AgentResult:
        now = datetime.now(UTC)
        return AgentResult(
            agent_id=self.id,
            status=status,
            summary=summary,
            findings=findings or [],
            metrics=metrics or {},
            recommendations=recommendations or [],
            started_at=now,
            finished_at=now,
            error=error,
            metadata=metadata or {},
        )

    def skipped(self, reason: str) -> AgentResult:
        """SKIPPED explícito — nunca mascarado como sucesso."""
        return self._result(AgentStatus.SKIPPED, reason)

    def success(
        self,
        summary: str,
        findings: list[Finding] | None = None,
        **kwargs: Any,
    ) -> AgentResult:
        status = AgentStatus.SUCCESS
        return self._result(status, summary, findings=findings, **kwargs)

    def partial(
        self, summary: str, findings: list[Finding] | None = None, **kwargs: Any
    ) -> AgentResult:
        return self._result(AgentStatus.PARTIAL, summary, findings=findings, **kwargs)

    def finding(
        self,
        title: str,
        *,
        severity: Severity = Severity.MEDIUM,
        tool: str = "builtin",
        rule_id: str = "",
        description: str = "",
        recommendation: str = "",
        **kwargs: Any,
    ) -> Finding:
        return Finding(
            title=title,
            severity=severity,
            agent=self.id,
            tool=tool,
            rule_id=rule_id,
            description=description,
            recommendation=recommendation,
            **kwargs,
        )
