"""Agentes de segurança: scanners internos, triagem, DAST, compliance."""

from pathlib import Path

from agents.security.api_security.agent import analyze_openapi
from agents.security.compliance.agent import ComplianceAgent
from agents.security.container.agent import check_dockerfile, scan_dockerfiles
from agents.security.dast.agent import DastAgent, is_authorized
from agents.security.iac.agent import scan_iac_builtin
from agents.security.remediation.agent import RemediationAgent
from agents.security.sast.agent import SastAgent
from agents.security.secrets.agent import SecretsAgent, scan_builtin
from agents.security.security_triage.agent import TriageAgent, triage_findings
from core.models import (
    AgentStatus,
    AppConfig,
    Classification,
    ExecutionContext,
    IntegrationConfig,
    Severity,
)
from core.orchestrator.orchestrator import Orchestrator


def _context(tmp_path: Path, config: AppConfig | None = None) -> ExecutionContext:
    return ExecutionContext(
        target_path=tmp_path,
        config=config or AppConfig(),
        output_dir=tmp_path / "reports",
    )


def test_secrets_scanner_interno_redige(tmp_path):
    fake_key = "AKIA" + "1234567890ABCDEF"
    (tmp_path / "config.py").write_text(
        f'CHAVE = "{fake_key}"\n', encoding="utf-8"
    )
    result = scan_builtin(tmp_path)
    assert len(result.findings) == 1
    assert fake_key not in result.findings[0].evidence
    assert result.findings[0].severity == Severity.CRITICAL


def test_secrets_ignora_placeholder_e_env_example(tmp_path):
    (tmp_path / ".env.example").write_text(
        'API_KEY="example-placeholder-value-123"\n', encoding="utf-8"
    )
    (tmp_path / "app.py").write_text(
        'TOKEN = "example-fake-token-value-123"\n', encoding="utf-8"
    )
    assert scan_builtin(tmp_path).findings == []


def test_container_checks(tmp_path):
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text(
        "FROM python:latest\nRUN curl https://exemplo.invalid/x.sh | sh\n",
        encoding="utf-8",
    )
    findings = check_dockerfile(dockerfile)
    rules = {f.rule_id for f in findings}
    assert "docker-unpinned-base" in rules
    assert "docker-curl-pipe-shell" in rules
    assert "docker-missing-user" in rules
    assert scan_dockerfiles(tmp_path).metrics["dockerfiles"] == 1


def test_iac_patterns(tmp_path):
    (tmp_path / "main.tf").write_text(
        'cidr_blocks = ["0.0.0.0/0"]\nacl = "public-read"\n', encoding="utf-8"
    )
    (tmp_path / "pod.yaml").write_text(
        "privileged: true\nrunAsUser: 0\n", encoding="utf-8"
    )
    findings = scan_iac_builtin(tmp_path).findings
    rules = {f.rule_id for f in findings}
    assert {"iac-open-ingress", "iac-public-bucket",
            "iac-privileged-container", "iac-run-as-root"} <= rules


def test_api_security_openapi():
    spec = {
        "servers": [{"url": "http://api.exemplo.local"}],
        "paths": {"/usuarios": {"get": {
            "parameters": [{"name": "api_key", "in": "query"}],
            "responses": {"200": {"description": "ok"}},
        }}},
    }
    rules = {f.rule_id for f in analyze_openapi(spec)}
    assert "api-http-server" in rules
    assert "api-missing-auth-scheme" in rules
    assert "api-unauthenticated-operation" in rules
    assert "api-sensitive-query-param" in rules


def test_triage_dedupe_fixture_e_critico(make_finding):
    original = make_finding()
    duplicate = make_finding(title="mesmo achado")
    fixture_low = make_finding(
        severity=Severity.LOW, file_path="tests/fixtures/x.py", rule_id="outra"
    )
    fixture_critical = make_finding(
        severity=Severity.CRITICAL, file_path="examples/x.py", rule_id="critica"
    )
    triaged = triage_findings([original, duplicate, fixture_low, fixture_critical])
    by_rule = {f.rule_id: f for f in triaged}
    assert triaged[1].classification == Classification.DUPLICATE
    assert triaged[1].duplicate_of == triaged[0].id
    assert by_rule["outra"].classification == Classification.FALSE_POSITIVE
    assert by_rule["critica"].classification == Classification.NEEDS_REVIEW
    assert triaged[0].classification == Classification.CONFIRMED


def test_triage_sem_achados_skipped(tmp_path):
    result = TriageAgent().execute(_context(tmp_path))
    assert result.status == AgentStatus.SKIPPED


def test_dast_bloqueado_sem_autorizacao(tmp_path):
    config = AppConfig(integrations={
        "zap": IntegrationConfig(
            enabled=True,
            endpoint="http://localhost:8090",
            options={"target_url": "http://alvo.exemplo.local"},
        )
    })
    result = DastAgent().execute(_context(tmp_path, config))
    assert result.status == AgentStatus.SKIPPED
    assert "authorized_targets" in result.summary
    assert is_authorized("http://localhost:8080/app", ["localhost:8080"])
    assert not is_authorized("http://outro.local", ["localhost:8080"])


def test_sast_sem_integracao_skipped_honesto(tmp_path):
    result = SastAgent().execute(_context(tmp_path))
    assert result.status == AgentStatus.SKIPPED
    assert "nenhuma integração habilitada" in result.summary


def test_remediation_so_recomenda(tmp_path, make_finding):
    context = _context(tmp_path)
    context.findings = [
        make_finding(
            cwe="CWE-89", recommendation="",
            classification=Classification.CONFIRMED,
        )
    ]
    result = RemediationAgent().execute(context)
    assert result.status == AgentStatus.SUCCESS
    assert "parametrizadas" in result.recommendations[0]
    assert "nenhuma alteração aplicada" in result.summary


def test_compliance_detecta_lacunas(tmp_path):
    result = ComplianceAgent().execute(_context(tmp_path))
    rules = {f.rule_id for f in result.findings}
    assert "compliance-gitignore" in rules
    assert "compliance-rules" in rules


def test_orchestrator_grupo_seguranca(tmp_path):
    (tmp_path / "app.py").write_text("print('ok')\n", encoding="utf-8")
    context = _context(tmp_path)
    results = Orchestrator().run_group("security", context)
    ids = [r.agent_id for r in results]
    assert ids.index("security-triage") > ids.index("secrets")
    assert ids[-1] == "security-audit"
    # SAST/SCA/DAST sem integração: SKIPPED honesto, não sucesso falso.
    by_id = {r.agent_id: r for r in results}
    assert by_id["sast"].status == AgentStatus.SKIPPED
    assert by_id["dast"].status == AgentStatus.SKIPPED
    assert by_id["secrets"].status in (AgentStatus.SUCCESS, AgentStatus.PARTIAL)


def test_secrets_agent_executa_sem_gitleaks(tmp_path):
    (tmp_path / "app.py").write_text("print('ok')\n", encoding="utf-8")
    result = SecretsAgent().execute(_context(tmp_path))
    assert result.status == AgentStatus.SUCCESS
    assert result.findings == []
