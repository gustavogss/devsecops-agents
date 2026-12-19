"""CLI (Typer): listar agentes, executar, validar config, gate e relatórios."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import typer

from core.agent_manager.manager import AgentManager
from core.config import ConfigError, load_config, load_policy
from core.evidence_manager.manager import EvidenceManager
from core.models import AgentResult, ExecutionContext, Finding
from core.orchestrator.orchestrator import Orchestrator
from core.policy_engine.engine import PolicyEngine
from core.reporting_engine.reporting import write_reports

app = typer.Typer(
    name="devsecops-agents",
    help="Agentes DevSecOps de segurança e observabilidade.",
    no_args_is_help=True,
)


def _context(config_path: Path | None, target: Path | None, output: Path | None):
    config = load_config(config_path)
    target_path = target or Path(config.project.target_path)
    output_dir = output or Path(config.output_dir)
    return ExecutionContext(
        target_path=target_path,
        config=config,
        environment=config.project.environment,
        output_dir=output_dir,
    )


@app.command("agents")
def list_agents(
    group: Annotated[str | None, typer.Option(help="security ou observability")] = None,
) -> None:
    """Lista os agentes registrados."""
    manager = AgentManager().discover()
    for agent in manager.list_agents(group):
        meta = agent.metadata
        typer.echo(f"{meta.id:<28} [{meta.group}] {meta.name}")


@app.command("validate-config")
def validate_config(
    config: Annotated[Path, typer.Argument(help="Arquivo YAML de configuração")],
) -> None:
    """Valida a configuração (schema Pydantic) sem executar agentes."""
    try:
        loaded = load_config(config)
    except ConfigError as exc:
        typer.echo(f"Configuração inválida: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    typer.echo(
        f"Configuração válida: projeto={loaded.project.name} "
        f"ambiente={loaded.project.environment} "
        f"integrações={sorted(loaded.integrations)}"
    )


@app.command("run")
def run(
    agent: Annotated[
        str,
        typer.Argument(
            help="ID do agente, 'security', 'observability' ou 'pipeline'"
        ),
    ],
    config: Annotated[Path | None, typer.Option("--config", "-c")] = None,
    target: Annotated[Path | None, typer.Option("--target", "-t")] = None,
    output: Annotated[Path | None, typer.Option("--output", "-o")] = None,
    parallel: Annotated[bool, typer.Option("--parallel")] = False,
    fail_on_gate: Annotated[bool, typer.Option("--fail-on-gate")] = False,
) -> None:
    """Executa um agente, um grupo ou o pipeline completo e gera relatórios."""
    try:
        context = _context(config, target, output)
    except ConfigError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from exc
    orchestrator = Orchestrator()
    if agent == "pipeline":
        results = orchestrator.run_pipeline(context, parallel=parallel)
    elif agent in ("security", "observability"):
        results = orchestrator.run_group(agent, context, parallel=parallel)
    else:
        results = [orchestrator.run_agent(agent, context)]

    gate = PolicyEngine(context.config.policy).evaluate(context.findings)
    evidence = EvidenceManager(context.output_dir / "evidence")
    for result in results:
        evidence.save_result(result)
        typer.echo(
            f"{result.agent_id:<28} {result.status.value:<8} "
            f"achados={len(result.findings)} — {result.summary}"
        )
    evidence.save_gate_decision(gate)
    files = write_reports(results, context.output_dir, gate)
    typer.echo(f"Relatórios: {', '.join(str(p) for p in files.values())}")
    typer.echo(f"Quality gate ({gate.policy_name}): {'APROVADO' if gate.passed else 'BLOQUEADO'}")
    for reason in gate.reasons:
        typer.echo(f"  - {reason}")
    if fail_on_gate and not gate.passed:
        raise typer.Exit(code=2)


@app.command("gate")
def gate_command(
    findings_file: Annotated[Path, typer.Argument(help="JSON com lista de achados")],
    policy: Annotated[Path | None, typer.Option("--policy", "-p")] = None,
) -> None:
    """Avalia achados contra a policy; exit code 2 quando bloqueado."""
    raw = json.loads(findings_file.read_text(encoding="utf-8"))
    items = raw["findings"] if isinstance(raw, dict) else raw
    findings = [Finding.model_validate(item) for item in items]
    policy_config = load_policy(policy) if policy else None
    decision = PolicyEngine(policy_config).evaluate(findings)
    typer.echo(decision.model_dump_json(indent=2))
    if not decision.passed:
        raise typer.Exit(code=2)


@app.command("report")
def report_command(
    results_file: Annotated[Path, typer.Argument(help="JSON de relatório gerado pelo run")],
    output: Annotated[Path, typer.Option("--output", "-o")] = Path("reports"),
) -> None:
    """Regenera relatórios JSON/Markdown/SARIF a partir de resultados salvos."""
    raw = json.loads(results_file.read_text(encoding="utf-8"))
    results = [AgentResult.model_validate(item) for item in raw.get("results", [])]
    files = write_reports(results, output)
    typer.echo(f"Relatórios gerados: {', '.join(str(p) for p in files.values())}")


if __name__ == "__main__":
    app()
