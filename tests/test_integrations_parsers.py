"""Parsers dos adaptadores com fixtures dos formatos reais."""

import pytest

from core.models import IntegrationConfig, Severity
from integrations.alertmanager.adapter import parse_alertmanager_alerts
from integrations.bandit.adapter import parse_bandit_json
from integrations.base import ToolUnavailable, require_endpoint
from integrations.checkov.adapter import parse_checkov_json
from integrations.defectdojo.adapter import build_import_payload
from integrations.dependency_check.adapter import (
    parse_dependency_check_json,
    parse_dependency_check_xml,
)
from integrations.gitleaks.adapter import parse_gitleaks_json
from integrations.hadolint.adapter import parse_hadolint_json
from integrations.jaeger.adapter import parse_jaeger_traces
from integrations.loki.adapter import count_error_lines, parse_loki_streams
from integrations.opentelemetry.adapter import audit_instrumentation
from integrations.pip_audit.adapter import parse_pip_audit_json
from integrations.prometheus.adapter import parse_prometheus_vector
from integrations.ruff.adapter import parse_ruff_json
from integrations.semgrep.adapter import parse_semgrep_json
from integrations.sonarqube.adapter import parse_sonarqube_issues
from integrations.trivy.adapter import parse_trivy_json
from integrations.zap.adapter import parse_zap_alerts


def test_parse_semgrep():
    data = {"results": [{
        "check_id": "python.django.security.injection",
        "path": "app/views.py",
        "start": {"line": 10}, "end": {"line": 10},
        "extra": {
            "message": "SQL injection", "severity": "ERROR",
            "lines": "cursor.execute(query)",
            "metadata": {"cwe": ["CWE-89: SQL Injection"], "references": []},
        },
    }]}
    findings = parse_semgrep_json(data)
    assert findings[0].cwe == "CWE-89"
    assert findings[0].severity == Severity.HIGH
    assert findings[0].line_start == 10


def test_parse_bandit():
    data = {"results": [{
        "issue_text": "Use of exec", "issue_severity": "HIGH",
        "issue_confidence": "HIGH", "test_id": "B102",
        "filename": "app.py", "line_number": 3, "code": "exec(x)",
        "issue_cwe": {"id": 78}, "more_info": "https://exemplo.invalid/b102",
    }]}
    findings = parse_bandit_json(data)
    assert findings[0].cwe == "CWE-78"
    assert findings[0].rule_id == "B102"


def test_parse_ruff_seguranca_vs_qualidade():
    data = [
        {"code": "S307", "message": "eval", "filename": "a.py",
         "location": {"row": 1}, "url": ""},
        {"code": "E501", "message": "linha longa", "filename": "a.py",
         "location": {"row": 2}, "url": ""},
    ]
    findings = parse_ruff_json(data)
    assert findings[0].severity == Severity.MEDIUM
    assert findings[1].severity == Severity.LOW


def test_parse_pip_audit():
    data = {"dependencies": [{
        "name": "requests", "version": "2.19.1",
        "vulns": [{
            "id": "PYSEC-2018-28", "aliases": ["CVE-2018-18074"],
            "fix_versions": ["2.20.0"], "description": "desc",
        }],
    }]}
    findings = parse_pip_audit_json(data)
    assert findings[0].cve == "CVE-2018-18074"
    assert "2.20.0" in findings[0].recommendation


def test_parse_dependency_check_json_e_xml():
    data = {"dependencies": [{
        "fileName": "lib.jar",
        "vulnerabilities": [{
            "name": "CVE-2021-44228", "severity": "CRITICAL",
            "cvssv3": {"baseScore": 10.0}, "cwes": ["CWE-502"],
            "description": "Log4Shell",
        }],
    }]}
    findings = parse_dependency_check_json(data)
    assert findings[0].severity == Severity.CRITICAL
    assert findings[0].cvss == 10.0

    xml = """<?xml version="1.0"?>
    <analysis xmlns="https://jeremylong.github.io/DependencyCheck/dependency-check.4.1.xsd">
      <dependencies><dependency>
        <fileName>lib.jar</fileName>
        <vulnerabilities><vulnerability>
          <name>CVE-2021-44228</name><severity>CRITICAL</severity>
          <description>desc</description>
          <cvssV3><baseScore>10.0</baseScore></cvssV3>
        </vulnerability></vulnerabilities>
      </dependency></dependencies>
    </analysis>"""
    xml_findings = parse_dependency_check_xml(xml)
    assert xml_findings[0].cve == "CVE-2021-44228"


def test_parse_trivy_vuln_misconfig_secret():
    data = {"Results": [{
        "Target": "requirements.txt",
        "Vulnerabilities": [{
            "VulnerabilityID": "CVE-2023-0001", "PkgName": "pacote",
            "InstalledVersion": "1.0", "FixedVersion": "1.1",
            "Severity": "HIGH", "CweIDs": ["CWE-79"],
            "CVSS": {"nvd": {"V3Score": 7.5}},
        }],
        "Misconfigurations": [{
            "ID": "AVD-1", "Title": "Ingress aberto", "Severity": "MEDIUM",
            "CauseMetadata": {"StartLine": 5}, "Resolution": "Restrinja.",
        }],
        "Secrets": [{
            "RuleID": "aws-key", "Title": "AWS Key", "Severity": "CRITICAL",
            "StartLine": 2, "Match": "valor-que-nao-deve-vazar",
        }],
    }]}
    findings = parse_trivy_json(data)
    assert len(findings) == 3
    assert findings[0].cvss == 7.5
    assert "valor-que-nao-deve-vazar" not in findings[2].evidence


def test_parse_gitleaks_redigido():
    data = [{
        "RuleID": "aws-access-key", "Description": "AWS Access Key",
        "File": "config.py", "StartLine": 4, "EndLine": 4,
        "Secret": "valor-secreto", "Match": "valor-secreto",
    }]
    findings = parse_gitleaks_json(data)
    assert findings[0].severity == Severity.CRITICAL
    assert "valor-secreto" not in findings[0].evidence
    assert "valor-secreto" not in findings[0].description


def test_parse_checkov_e_hadolint():
    checkov = {"results": {"failed_checks": [{
        "check_id": "CKV_AWS_24", "check_name": "SSH aberto",
        "file_path": "/main.tf", "file_line_range": [3, 9],
        "resource": "aws_security_group.x", "severity": "HIGH",
    }]}}
    assert parse_checkov_json(checkov)[0].rule_id == "CKV_AWS_24"
    hadolint = [{"code": "DL3007", "message": "latest", "file": "Dockerfile",
                 "line": 1, "level": "warning"}]
    assert parse_hadolint_json(hadolint)[0].severity == Severity.MEDIUM


def test_parse_zap_e_sonarqube():
    zap = {"alerts": [{
        "alert": "SQL Injection", "risk": "High", "pluginId": "40018",
        "cweid": "89", "description": "d", "solution": "parametrizar",
        "url": "http://localhost:8080/x", "reference": "https://exemplo.invalid",
    }]}
    findings = parse_zap_alerts(zap)
    assert findings[0].cwe == "CWE-89"
    assert findings[0].severity == Severity.HIGH

    sonar = {"issues": [{
        "message": "Bug", "severity": "BLOCKER", "rule": "python:S123",
        "component": "projeto:app.py", "line": 7, "type": "VULNERABILITY",
        "status": "OPEN",
    }]}
    sonar_findings = parse_sonarqube_issues(sonar)
    assert sonar_findings[0].severity == Severity.CRITICAL
    assert sonar_findings[0].file_path == "app.py"


def test_defectdojo_payload(make_finding):
    payload = build_import_payload(
        [make_finding(cwe="CWE-89")], product_name="app", engagement_name="ci"
    )
    assert payload["findings"][0]["cwe"] == 89
    assert payload["scan_type"] == "Generic Findings Import"


def test_parse_prometheus_loki_jaeger_alertmanager():
    vector = {"status": "success", "data": {"result": [
        {"metric": {"job": "app"}, "value": [123, "0.42"]},
        {"metric": {"job": "db"}, "value": [123, "invalido"]},
    ]}}
    samples = parse_prometheus_vector(vector)
    assert samples == [{"labels": {"job": "app"}, "value": 0.42}]

    loki = {"status": "success", "data": {"result": [{
        "stream": {"job": "app"},
        "values": [["1", "INFO ok"], ["2", "ERROR falhou"]],
    }]}}
    entries = parse_loki_streams(loki)
    assert count_error_lines(entries) == 1

    jaeger = {"data": [{
        "traceID": "abc",
        "spans": [
            {"duration": 2_500_000, "tags": [{"key": "error", "value": True}]},
            {"duration": 1000, "tags": []},
        ],
    }]}
    traces = parse_jaeger_traces(jaeger)
    assert traces[0]["error_spans"] == 1
    assert traces[0]["duration_seconds"] == 2.5

    alerts = parse_alertmanager_alerts([{
        "labels": {"alertname": "ServicoFora", "severity": "critical"},
        "status": {"state": "active"},
        "annotations": {"summary": "fora do ar"},
        "startsAt": "2026-12-19T00:00:00Z",
    }])
    assert alerts[0]["name"] == "ServicoFora"


def test_opentelemetry_audit(tmp_path):
    result = audit_instrumentation(tmp_path)
    assert result.metrics["otel_dependency"] == 0.0
    assert any(f.rule_id == "otel-missing-instrumentation" for f in result.findings)
    (tmp_path / "requirements.txt").write_text("opentelemetry-sdk\n", encoding="utf-8")
    (tmp_path / "app.py").write_text("from opentelemetry import trace\n", encoding="utf-8")
    (tmp_path / ".env.example").write_text("OTEL_SERVICE_NAME=app\n", encoding="utf-8")
    result2 = audit_instrumentation(tmp_path)
    assert result2.findings == []


def test_require_endpoint_honesto():
    with pytest.raises(ToolUnavailable):
        require_endpoint(IntegrationConfig(enabled=False), "zap")
    with pytest.raises(ToolUnavailable):
        require_endpoint(IntegrationConfig(enabled=True), "zap")
    assert require_endpoint(
        IntegrationConfig(enabled=True, endpoint="http://localhost:8090"), "zap"
    ) == "http://localhost:8090"
