"""Contratos Pydantic e configuração."""

from pathlib import Path

import pytest
from pydantic import ValidationError

from core.config import ConfigError, load_config, load_policy, resolve_token
from core.models import (
    AppConfig,
    Classification,
    Finding,
    IntegrationConfig,
    Severity,
)

ROOT = Path(__file__).resolve().parents[1]


def test_finding_normaliza_cwe_e_fingerprint():
    finding = Finding(title="X", agent="sast", cwe="79")
    assert finding.cwe == "CWE-79"
    assert len(finding.fingerprint) == 24


def test_finding_rejeita_cwe_e_cve_invalidos():
    with pytest.raises(ValidationError):
        Finding(title="X", agent="sast", cwe="ABC")
    with pytest.raises(ValidationError):
        Finding(title="X", agent="sast", cve="CVE-123")


def test_finding_sanitiza_evidencia():
    finding = Finding(
        title="X", agent="secrets", evidence="password=valor-secreto-123 contato a@b.com"
    )
    assert "valor-secreto-123" not in finding.evidence
    assert "a@b.com" not in finding.evidence


def test_finding_rejeita_linha_invertida():
    with pytest.raises(ValidationError):
        Finding(title="X", agent="sast", line_start=10, line_end=5)


def test_severity_from_cvss():
    assert Severity.from_cvss(9.8) == Severity.CRITICAL
    assert Severity.from_cvss(7.5) == Severity.HIGH
    assert Severity.from_cvss(5.0) == Severity.MEDIUM
    assert Severity.from_cvss(0.5) == Severity.LOW
    assert Severity.from_cvss(None) == Severity.MEDIUM


def test_config_rejeita_segredo_em_options():
    with pytest.raises(ValidationError):
        IntegrationConfig(enabled=True, options={"api_key": "valor"})


def test_config_rejeita_endpoint_com_credencial():
    with pytest.raises(ValidationError):
        IntegrationConfig(enabled=True, endpoint="https://user:pass@exemplo.com")


def test_config_rejeita_token_env_como_valor():
    with pytest.raises(ValidationError):
        IntegrationConfig(enabled=True, token_env="valor-do-token")


def test_config_exemplo_valida():
    config = load_config(ROOT / "examples" / "config.example.yaml")
    assert config.project.name == "meu-projeto"
    assert config.integration("semgrep").enabled
    assert not config.integration("zap").enabled
    assert config.authorized_targets


def test_config_inexistente_e_invalida(tmp_path):
    with pytest.raises(ConfigError):
        load_config(tmp_path / "nada.yaml")
    bad = tmp_path / "bad.yaml"
    bad.write_text("project: [1, 2", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(bad)
    invalid = tmp_path / "invalid.yaml"
    invalid.write_text("timeout_seconds: -5\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(invalid)


def test_policies_versionadas_carregam():
    default = load_policy(ROOT / "policies" / "default.yaml")
    production = load_policy(ROOT / "policies" / "production.yaml")
    assert default.name == "default"
    assert Severity.MEDIUM in production.block_severities


def test_resolve_token_por_nome(monkeypatch):
    monkeypatch.setenv("MEU_TOKEN_TESTE", "valor")
    assert resolve_token("MEU_TOKEN_TESTE") == "valor"
    assert resolve_token("NAO_EXISTE_XYZ") is None
    assert resolve_token(None) is None


def test_app_config_habilita_agentes():
    config = AppConfig(disabled_agents=["dast"])
    assert not config.is_agent_enabled("dast")
    assert config.is_agent_enabled("sast")
    config2 = AppConfig(enabled_agents=["sast"])
    assert config2.is_agent_enabled("sast")
    assert not config2.is_agent_enabled("sca")


def test_classificacoes_completas():
    assert {c.value for c in Classification} == {
        "CONFIRMED", "FALSE_POSITIVE", "NEEDS_REVIEW",
        "DUPLICATE", "ACCEPTED_RISK", "FIXED",
    }
