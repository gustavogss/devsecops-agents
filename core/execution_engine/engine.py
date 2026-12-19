"""Execution Engine: execução controlada, com timeout e isolamento de erros."""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout

from core.base import BaseAgent
from core.logging_utils import get_logger
from core.models import AgentResult, AgentStatus, ExecutionContext
from core.security import sanitize_text

logger = get_logger(__name__)


class ExecutionEngine:
    """Executa um agente por vez com timeout e captura consistente de falhas."""

    def __init__(self, default_timeout_seconds: float = 300.0):
        self.default_timeout_seconds = default_timeout_seconds

    def run_agent(
        self,
        agent: BaseAgent,
        context: ExecutionContext,
        *,
        timeout_seconds: float | None = None,
    ) -> AgentResult:
        timeout = timeout_seconds or context.config.timeout_seconds or self.default_timeout_seconds
        started = time.monotonic()
        logger.info(
            "executando agente",
            extra={"extra_fields": {"agent": agent.id, "run_id": context.run_id}},
        )
        try:
            with ThreadPoolExecutor(max_workers=1) as pool:
                future = pool.submit(agent.execute, context)
                result = future.result(timeout=timeout)
        except FutureTimeout:
            result = AgentResult(
                agent_id=agent.id,
                status=AgentStatus.FAILED,
                summary=f"Timeout após {timeout}s",
                error=f"Execução excedeu o timeout de {timeout}s",
            )
        except Exception as exc:  # fronteira: erro do agente não derruba o pipeline
            logger.exception("falha no agente", extra={"extra_fields": {"agent": agent.id}})
            result = AgentResult(
                agent_id=agent.id,
                status=AgentStatus.FAILED,
                summary="Falha inesperada durante a execução",
                error=sanitize_text(f"{type(exc).__name__}: {exc}"),
            )
        if not isinstance(result, AgentResult):
            result = AgentResult(
                agent_id=agent.id,
                status=AgentStatus.FAILED,
                summary="Agente retornou resultado fora do contrato",
                error=f"Tipo retornado: {type(result).__name__}",
            )
        result.duration_seconds = round(time.monotonic() - started, 3)
        context.add_result(result)
        logger.info(
            "agente concluído",
            extra={
                "extra_fields": {
                    "agent": agent.id,
                    "status": result.status.value,
                    "findings": len(result.findings),
                }
            },
        )
        return result
