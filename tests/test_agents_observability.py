"""Agentes de observabilidade com HTTP mockado."""

from pathlib import Path

from agents.observability.alerting.agent import AlertingAgent, analyze_alert_rules
from agents.observability.audit.agent import ObservabilityAuditAgent
from agents.observability.availability.agent import AvailabilityAgent
from agents.observability.incident_analysis.agent import IncidentAnalysisAgent
from agents.observability.logs.agent import LogsAgent
from agents.observability.metrics.agent import MetricsAgent
from agents.observability.reporting.agent import ObservabilityReportingAgent
from agents.observability.tracing.agent import TracingAgent
from core.models import (
    AgentResult,
    AgentStatus,
    AppConfig,
    ExecutionContext,
    ObservabilityConfig,
    Severity,
)


def _context(tmp_path: Path, config: AppConfig) -> ExecutionContext:
    return ExecutionContext(
        target_path=tmp_path, config=config, output_dir=tmp_path / "reports"
    )


def test_metrics_sem_prometheus_skipped(tmp_path):
    result = MetricsAgent().execute(_context(tmp_path, AppConfig()))
    assert result.status == AgentStatus.SKIPPED


def test_metrics_limiar_excedido(tmp_path, monkeypatch):
    def fake_get(url, **kwargs):
        query = kwargs.get("params", {}).get("query", "")
        value = "0.99" if "node_cpu" in query else "0.10"
        if query == "up":
            value = "1"
        return {"status": "success", "data": {"result": [
            {"metric": {}, "value": [1, value]}
        ]}}

    monkeypatch.setattr("integrations.prometheus.adapter.http_get_json", fake_get)
    config = AppConfig(observability=ObservabilityConfig(
        prometheus_url="http://localhost:9090"
    ))
    result = MetricsAgent().execute(_context(tmp_path, config))
    assert result.status == AgentStatus.SUCCESS
    assert any(f.rule_id == "metrics-cpu_ratio" for f in result.findings)


def test_logs_taxa_de_erro(tmp_path, monkeypatch):
    def fake_get(url, **kwargs):
        values = [[str(i), "ERROR falhou"] for i in range(8)]
        values += [[str(i), "INFO ok"] for i in range(8, 10)]
        return {"status": "success", "data": {"result": [
            {"stream": {"job": "app"}, "values": values}
        ]}}

    monkeypatch.setattr("integrations.loki.adapter.http_get_json", fake_get)
    config = AppConfig(observability=ObservabilityConfig(
        loki_url="http://localhost:3100"
    ))
    result = LogsAgent().execute(_context(tmp_path, config))
    assert result.metrics["log_error_ratio"] == 0.8
    assert result.findings


def test_tracing_erros_e_lentidao(tmp_path, monkeypatch):
    def fake_get(url, **kwargs):
        if url.endswith("/api/services"):
            return {"data": ["app"]}
        return {"data": [{
            "traceID": "abc",
            "spans": [{"duration": 3_000_000,
                       "tags": [{"key": "error", "value": True}]}],
        }]}

    monkeypatch.setattr("integrations.jaeger.adapter.http_get_json", fake_get)
    config = AppConfig(observability=ObservabilityConfig(
        jaeger_url="http://localhost:16686"
    ))
    result = TracingAgent().execute(_context(tmp_path, config))
    rules = {f.rule_id for f in result.findings}
    assert rules == {"tracing-error-spans", "tracing-slow"}


def test_availability_health_checks(tmp_path, monkeypatch):
    responses = {
        "http://localhost:8080/health": (200, 0.05, ""),
        "http://localhost:9090/health": (0, 0.01, "connection refused"),
    }
    monkeypatch.setattr(
        "agents.observability.availability.agent.http_probe",
        lambda url: responses[url],
    )
    config = AppConfig(observability=ObservabilityConfig(
        health_urls=list(responses)
    ))
    result = AvailabilityAgent().execute(_context(tmp_path, config))
    assert result.metrics["availability_ratio"] == 0.5
    assert result.findings[0].severity == Severity.CRITICAL


def test_alerting_regras_e_alertmanager(tmp_path, monkeypatch):
    problems = analyze_alert_rules([{"groups": [{"rules": [
        {"alert": "SemSeveridade", "expr": "up == 0"},
        {"alert": "SemSeveridade", "expr": "up == 0",
         "for": "5m", "labels": {"severity": "critical"},
         "annotations": {"runbook_url": "https://exemplo.invalid"}},
    ]}]}])
    assert len(problems) == 4  # severidade, runbook, for, duplicado

    (tmp_path / "alert-rules.yml").write_text(
        "groups:\n  - name: app\n    rules:\n      - alert: AppFora\n"
        "        expr: up == 0\n",
        encoding="utf-8",
    )
    result = AlertingAgent().execute(_context(tmp_path, AppConfig()))
    assert result.status == AgentStatus.SUCCESS
    assert result.findings


def test_observability_audit_cobertura(tmp_path):
    result = ObservabilityAuditAgent().execute(_context(tmp_path, AppConfig()))
    rules = {f.rule_id for f in result.findings}
    assert "obs-missing-prometheus" in rules
    assert "otel-missing-instrumentation" in rules


def test_incident_correlacao_multi_sinal(tmp_path, make_finding):
    context = _context(tmp_path, AppConfig())
    context.findings = [
        make_finding(agent="metrics", severity=Severity.HIGH, rule_id="m1"),
        make_finding(agent="logs", severity=Severity.CRITICAL, rule_id="l1"),
    ]
    result = IncidentAnalysisAgent().execute(context)
    assert result.findings
    assert result.findings[0].rule_id == "incident-multi-signal"

    context2 = _context(tmp_path, AppConfig())
    context2.findings = [make_finding(agent="metrics", severity=Severity.LOW)]
    assert IncidentAnalysisAgent().execute(context2).findings == []


def test_reporting_gera_arquivos(tmp_path):
    context = _context(tmp_path, AppConfig())
    context.results = [AgentResult(agent_id="metrics", status=AgentStatus.SUCCESS)]
    result = ObservabilityReportingAgent().execute(context)
    assert result.status == AgentStatus.SUCCESS
    assert len(result.evidence_paths) == 3
    assert all(Path(p).is_file() for p in result.evidence_paths)
