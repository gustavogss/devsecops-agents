"""API opcional (FastAPI) com autenticação por token via ambiente.

Seguro por padrão: sem ``DEVSECOPS_API_TOKEN`` definido, todos os
endpoints exceto /health respondem 503. Nenhum segredo fica no código.
Instale com: pip install ".[api]" e rode: uvicorn core.api:app
"""

from __future__ import annotations

import hmac
import os
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from core.agent_manager.manager import AgentManager
from core.models import AppConfig, ExecutionContext, Finding, PolicyConfig
from core.orchestrator.orchestrator import Orchestrator
from core.policy_engine.engine import PolicyEngine
from core.security import SecurityError, validate_path_within


class RunRequest(BaseModel):
    agent_id: str = Field(pattern=r"^[a-z0-9_-]+$")
    target_path: str = "."
    config: dict[str, Any] = Field(default_factory=dict)


class GateRequest(BaseModel):
    findings: list[Finding]
    policy: PolicyConfig | None = None


def _require_token(x_api_token: str | None = Header(default=None)) -> None:
    expected = os.environ.get("DEVSECOPS_API_TOKEN")
    if not expected:
        raise HTTPException(
            status_code=503,
            detail="API desabilitada: defina DEVSECOPS_API_TOKEN no ambiente/CI secret",
        )
    if not x_api_token or not hmac.compare_digest(x_api_token, expected):
        raise HTTPException(status_code=401, detail="Token inválido ou ausente")


def create_app() -> FastAPI:
    app = FastAPI(title="DevSecOps Agents API", version="0.1.0")

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/agents", dependencies=[Depends(_require_token)])
    def agents() -> list[dict[str, Any]]:
        manager = AgentManager().discover()
        return [a.metadata.model_dump() for a in manager.list_agents()]

    @app.post("/config/validate", dependencies=[Depends(_require_token)])
    def validate_config(payload: dict[str, Any]) -> dict[str, Any]:
        config = AppConfig.model_validate(payload)
        return {"valid": True, "project": config.project.name}

    @app.post("/runs", dependencies=[Depends(_require_token)])
    def run_agent(payload: RunRequest) -> dict[str, Any]:
        config = AppConfig.model_validate(payload.config)
        allowed_root = Path(os.environ.get("DEVSECOPS_ALLOWED_ROOT", ".")).resolve()
        try:
            target = validate_path_within(allowed_root, Path(payload.target_path))
        except SecurityError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        context = ExecutionContext(
            target_path=target,
            config=config,
            environment=config.project.environment,
            output_dir=Path(config.output_dir),
        )
        result = Orchestrator().run_agent(payload.agent_id, context)
        return result.model_dump(mode="json")

    @app.post("/policy/evaluate", dependencies=[Depends(_require_token)])
    def evaluate(payload: GateRequest) -> dict[str, Any]:
        decision = PolicyEngine(payload.policy).evaluate(payload.findings)
        return decision.model_dump(mode="json")

    return app


app = create_app()
