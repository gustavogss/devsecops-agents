"""Agent Manager: registro, descoberta, habilitação e consulta de agentes."""

from __future__ import annotations

from core.base import BaseAgent
from core.logging_utils import get_logger

logger = get_logger(__name__)


class AgentNotFoundError(KeyError):
    """Agente solicitado não está registrado."""


class AgentManager:
    """Registro central de agentes com controle de habilitação."""

    def __init__(self) -> None:
        self._agents: dict[str, BaseAgent] = {}
        self._disabled: set[str] = set()

    def register(self, agent: BaseAgent) -> None:
        if agent.id in self._agents:
            raise ValueError(f"Agente duplicado: {agent.id}")
        self._agents[agent.id] = agent
        logger.info("agente registrado", extra={"extra_fields": {"agent": agent.id}})

    def discover(self) -> AgentManager:
        """Descobre e registra todos os agentes conhecidos do módulo."""
        from core.agent_manager.registry import build_all_agents

        for agent in build_all_agents():
            if agent.id not in self._agents:
                self.register(agent)
        return self

    def get(self, agent_id: str) -> BaseAgent:
        try:
            return self._agents[agent_id]
        except KeyError as exc:
            raise AgentNotFoundError(f"Agente não registrado: {agent_id}") from exc

    def list_agents(self, group: str | None = None) -> list[BaseAgent]:
        agents = sorted(self._agents.values(), key=lambda a: (a.metadata.group, a.id))
        if group:
            agents = [a for a in agents if a.metadata.group == group]
        return agents

    def enable(self, agent_id: str) -> None:
        self.get(agent_id)
        self._disabled.discard(agent_id)

    def disable(self, agent_id: str) -> None:
        self.get(agent_id)
        self._disabled.add(agent_id)

    def is_enabled(self, agent_id: str) -> bool:
        return agent_id in self._agents and agent_id not in self._disabled
