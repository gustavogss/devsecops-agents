"""Segurança de execução: sanitização, caminhos, allowlist, timeout."""

import time
from pathlib import Path

import pytest

from core.agent_manager.manager import AgentManager, AgentNotFoundError
from core.base import BaseAgent
from core.execution_engine.engine import ExecutionEngine
from core.models import AgentMetadata, AgentResult, AgentStatus, ExecutionContext
from core.security import (
    CommandRunner,
    SecurityError,
    safe_join,
    sanitize_text,
    validate_path_within,
)


def test_sanitize_remove_segredos_e_pii():
    text = sanitize_text(
        "Authorization: Bearer abcdef1234567890 password=segredo123 "
        "email pessoa@exemplo.com cpf 123.456.789-09"
    )
    assert "abcdef1234567890" not in text
    assert "segredo123" not in text
    assert "pessoa@exemplo.com" not in text
    assert "123.456.789-09" not in text


def test_path_traversal_bloqueado(tmp_path):
    with pytest.raises(SecurityError):
        validate_path_within(tmp_path, Path("../fora.txt"))
    with pytest.raises(SecurityError):
        safe_join(tmp_path, "..", "fora.txt")
    assert safe_join(tmp_path, "dentro.txt").parent == tmp_path.resolve()


def test_command_runner_allowlist():
    runner = CommandRunner()
    assert runner.is_allowed("bandit")
    assert not runner.is_allowed("rm")
    with pytest.raises(SecurityError):
        runner.run(["rm", "-rf", "/"])
    with pytest.raises(SecurityError):
        runner.run([])


def test_command_runner_sem_shell_e_timeout():
    runner = CommandRunner(timeout_seconds=5)
    if not runner.available("ruff"):
        pytest.skip("ruff não instalado no ambiente")
    result = runner.run(["ruff", "--version; echo injetado"])
    assert "injetado" not in result.stdout or result.returncode != 0


class _SlowAgent(BaseAgent):
    metadata = AgentMetadata(
        id="slow", name="Slow", group="security", objective="dormir"
    )

    def execute(self, context: ExecutionContext) -> AgentResult:
        time.sleep(2)
        return self.success("acordou")


class _BrokenAgent(BaseAgent):
    metadata = AgentMetadata(
        id="broken", name="Broken", group="security", objective="falhar"
    )

    def execute(self, context: ExecutionContext) -> AgentResult:
        raise RuntimeError("falha com password=segredo123")


def test_execution_engine_timeout(context):
    result = ExecutionEngine().run_agent(_SlowAgent(), context, timeout_seconds=0.2)
    assert result.status == AgentStatus.FAILED
    assert "Timeout" in result.summary


def test_execution_engine_isola_erro_e_sanitiza(context):
    result = ExecutionEngine().run_agent(_BrokenAgent(), context)
    assert result.status == AgentStatus.FAILED
    assert "segredo123" not in (result.error or "")


def test_agent_manager_registro_e_habilitacao():
    manager = AgentManager().discover()
    assert len(manager.list_agents()) == 22
    assert len(manager.list_agents("security")) == 12
    assert len(manager.list_agents("observability")) == 10
    manager.disable("dast")
    assert not manager.is_enabled("dast")
    manager.enable("dast")
    assert manager.is_enabled("dast")
    with pytest.raises(AgentNotFoundError):
        manager.get("inexistente")
    with pytest.raises(ValueError):
        manager.register(manager.get("sast"))
