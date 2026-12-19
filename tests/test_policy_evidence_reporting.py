"""Policy Engine, Evidence Manager e Reporting Engine."""

import json
from datetime import UTC, datetime, timedelta

from core.evidence_manager.manager import EvidenceManager
from core.models import (
    AgentResult,
    AgentStatus,
    Classification,
    ExceptionRecord,
    PolicyConfig,
    Severity,
)
from core.policy_engine.engine import PolicyEngine
from core.reporting_engine.reporting import to_json, to_markdown, to_sarif, write_reports


def test_gate_bloqueia_critico_confirmado(make_finding):
    finding = make_finding(
        severity=Severity.CRITICAL, classification=Classification.CONFIRMED
    )
    decision = PolicyEngine().evaluate([finding])
    assert not decision.passed
    assert finding.id in decision.blocking_finding_ids


def test_gate_aprova_baixo_e_corrigido(make_finding):
    findings = [
        make_finding(severity=Severity.LOW, classification=Classification.CONFIRMED),
        make_finding(severity=Severity.CRITICAL, classification=Classification.FIXED),
    ]
    assert PolicyEngine().evaluate(findings).passed


def test_gate_falso_positivo_exige_justificativa(make_finding):
    sem = make_finding(classification=Classification.FALSE_POSITIVE, justification="")
    assert not PolicyEngine().evaluate([sem]).passed
    com = make_finding(
        classification=Classification.FALSE_POSITIVE,
        justification="Fixture sintética sem código de produção afetado.",
    )
    assert PolicyEngine().evaluate([com]).passed


def test_gate_risco_aceito_exige_excecao_formal(make_finding):
    finding = make_finding(classification=Classification.ACCEPTED_RISK)
    assert not PolicyEngine().evaluate([finding]).passed
    exception = ExceptionRecord(
        finding_fingerprint=finding.fingerprint,
        justification="Risco avaliado e aceito pelo comitê de segurança.",
        approved_by="responsavel",
        approval_reference="ATA-2026-001",
        expires_at=datetime.now(UTC) + timedelta(days=30),
    )
    assert PolicyEngine().evaluate([finding], exceptions=[exception]).passed
    expired = exception.model_copy(
        update={"expires_at": datetime.now(UTC) - timedelta(days=1)}
    )
    assert not PolicyEngine().evaluate([finding], exceptions=[expired]).passed


def test_gate_duplicado_sem_referencia_bloqueia(make_finding):
    finding = make_finding(classification=Classification.DUPLICATE, duplicate_of=None)
    assert not PolicyEngine().evaluate([finding]).passed
    ok = make_finding(classification=Classification.DUPLICATE, duplicate_of="abc")
    assert PolicyEngine().evaluate([ok]).passed


def test_gate_limites_cvss_e_quantidade(make_finding):
    policy = PolicyConfig(max_cvss=7.0, max_findings_by_severity={"MEDIUM": 1})
    findings = [
        make_finding(severity=Severity.MEDIUM, cvss=8.0),
        make_finding(severity=Severity.MEDIUM, title="outro"),
    ]
    decision = PolicyEngine(policy).evaluate(findings)
    assert not decision.passed
    assert any("CVSS" in reason for reason in decision.reasons)


def test_evidence_manager_hash_e_adulteracao(tmp_path, make_finding):
    manager = EvidenceManager(tmp_path / "evidence")
    result = AgentResult(
        agent_id="sast", status=AgentStatus.SUCCESS, findings=[make_finding()]
    )
    path = manager.save_result(result)
    manager.save_raw_report("semgrep", "relatório com password=segredo123")
    assert manager.verify() == []
    assert "segredo123" not in (tmp_path / "evidence" / "raw").rglob("*.txt").__next__().read_text()
    path.write_text("adulterado", encoding="utf-8")
    assert manager.verify() == ["results/sast.json"]
    assert len(manager.history()) == 2


def test_reporting_json_markdown_sarif(tmp_path, make_finding):
    finding = make_finding(cwe="CWE-89", recommendation="Use consultas parametrizadas.")
    results = [
        AgentResult(
            agent_id="sast", status=AgentStatus.SUCCESS,
            summary="ok", findings=[finding],
        )
    ]
    gate = PolicyEngine().evaluate([finding])
    document = json.loads(to_json(results, gate))
    assert document["summary"]["findings"] == 1
    assert document["gate"]["passed"] is False
    markdown = to_markdown(results, gate)
    assert "BLOQUEADO" in markdown and "sast" in markdown
    sarif = json.loads(to_sarif(results))
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["results"][0]["level"] == "error"
    assert run["tool"]["driver"]["rules"]
    files = write_reports(results, tmp_path / "reports", gate)
    assert all(path.is_file() for path in files.values())
