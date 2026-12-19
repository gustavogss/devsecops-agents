"""CLI (Typer) e API opcional (FastAPI)."""

import json
from pathlib import Path

from typer.testing import CliRunner

from core.cli import app

ROOT = Path(__file__).resolve().parents[1]
runner = CliRunner()


def test_cli_lista_agentes():
    result = runner.invoke(app, ["agents"])
    assert result.exit_code == 0
    assert "security-orchestrator" in result.output
    assert "observability-reporting" in result.output


def test_cli_validate_config():
    ok = runner.invoke(
        app, ["validate-config", str(ROOT / "examples" / "config.example.yaml")]
    )
    assert ok.exit_code == 0
    assert "válida" in ok.output
    bad = runner.invoke(app, ["validate-config", "/nao/existe.yaml"])
    assert bad.exit_code == 2


def test_cli_run_secrets_e_gate(tmp_path):
    (tmp_path / "app.py").write_text("print('ok')\n", encoding="utf-8")
    result = runner.invoke(app, [
        "run", "secrets", "--target", str(tmp_path),
        "--output", str(tmp_path / "reports"),
    ])
    assert result.exit_code == 0
    assert (tmp_path / "reports" / "devsecops-report.sarif").is_file()
    assert (tmp_path / "reports" / "evidence" / "manifest.json").is_file()

    findings_file = tmp_path / "findings.json"
    findings_file.write_text(json.dumps([{
        "title": "Crítico", "severity": "CRITICAL", "agent": "sast",
        "classification": "CONFIRMED", "evidence": "prova",
    }]), encoding="utf-8")
    gate = runner.invoke(app, ["gate", str(findings_file)])
    assert gate.exit_code == 2
    assert '"passed": false' in gate.output


def test_cli_report_regenera(tmp_path):
    (tmp_path / "app.py").write_text("print('ok')\n", encoding="utf-8")
    runner.invoke(app, [
        "run", "secrets", "--target", str(tmp_path),
        "--output", str(tmp_path / "reports"),
    ])
    result = runner.invoke(app, [
        "report", str(tmp_path / "reports" / "devsecops-report.json"),
        "--output", str(tmp_path / "regen"),
    ])
    assert result.exit_code == 0
    assert (tmp_path / "regen" / "devsecops-report.md").is_file()


def test_api_sem_token_configurado_503(monkeypatch):
    from fastapi.testclient import TestClient

    from core.api import create_app

    monkeypatch.delenv("DEVSECOPS_API_TOKEN", raising=False)
    client = TestClient(create_app())
    assert client.get("/health").status_code == 200
    assert client.get("/agents").status_code == 503


def test_api_com_token_e_traversal(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient

    from core.api import create_app

    monkeypatch.setenv("DEVSECOPS_API_TOKEN", "token-de-teste")
    monkeypatch.setenv("DEVSECOPS_ALLOWED_ROOT", str(tmp_path))
    client = TestClient(create_app())
    headers = {"X-API-Token": "token-de-teste"}
    assert client.get("/agents", headers=headers).status_code == 200
    assert client.get("/agents", headers={"X-API-Token": "errado"}).status_code == 401

    validated = client.post(
        "/config/validate", json={"project": {"name": "x"}}, headers=headers
    )
    assert validated.json()["valid"] is True

    traversal = client.post(
        "/runs",
        json={"agent_id": "secrets", "target_path": "../fora"},
        headers=headers,
    )
    assert traversal.status_code == 400

    gate = client.post(
        "/policy/evaluate",
        json={"findings": [{
            "title": "Crítico", "severity": "CRITICAL", "agent": "sast",
            "classification": "CONFIRMED", "evidence": "prova",
        }]},
        headers=headers,
    )
    assert gate.json()["passed"] is False
