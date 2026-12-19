"""Workflows, skills, agent.md e documentação estrutural."""

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]

EXPECTED_WORKFLOWS = [
    "security-sast.yml", "security-sca.yml", "security-secrets.yml",
    "security-container.yml", "security-iac.yml", "security-dast.yml",
    "security-triage.yml", "security-audit.yml",
    "observability-metrics.yml", "observability-logs.yml",
    "observability-performance.yml", "observability-audit.yml",
    "security-observability-pipeline.yml",
]


def test_todos_os_yaml_validos():
    files = (
        list((ROOT / ".github" / "workflows").glob("*.yml"))
        + list((ROOT / "workflows").glob("*.yml"))
        + list((ROOT / "rules").glob("*.yaml"))
        + list((ROOT / "policies").glob("*.yaml"))
        + list((ROOT / "examples").glob("*.yaml"))
        + [ROOT / ".github" / "dependabot.yml"]
    )
    assert len(files) >= 30
    for path in files:
        assert yaml.safe_load(path.read_text(encoding="utf-8")) is not None, path


def test_workflows_reutilizaveis_e_pipeline():
    for name in EXPECTED_WORKFLOWS:
        assert (ROOT / "workflows" / name).is_file(), name
        assert (ROOT / ".github" / "workflows" / name).is_file(), name
        document = yaml.safe_load(
            (ROOT / "workflows" / name).read_text(encoding="utf-8")
        )
        assert document["permissions"] == {"contents": "read"}
    pipeline = yaml.safe_load(
        (ROOT / "workflows" / "security-observability-pipeline.yml")
        .read_text(encoding="utf-8")
    )
    jobs = pipeline["jobs"]
    assert jobs["build-quality-gate"]["needs"]
    assert jobs["production"]["environment"] == "production"
    assert jobs["homologation-audit"]["environment"] == "homologation"


def test_agent_md_contrato_completo():
    agent_docs = list((ROOT / "agents").rglob("agent.md"))
    assert len(agent_docs) == 22
    for path in agent_docs:
        text = path.read_text(encoding="utf-8")
        for section in range(1, 15):
            assert f"## {section}." in text, f"{path} sem seção {section}"


def test_skills_completas():
    skills = list((ROOT / "skills").rglob("SKILL.md"))
    assert len(skills) == 17
    for path in skills:
        text = path.read_text(encoding="utf-8")
        for heading in ("## Entradas", "## Saídas", "## Ferramentas",
                        "## Critérios de validação", "## Exemplo"):
            assert heading in text, f"{path} sem {heading}"


def test_documentos_obrigatorios():
    for name in ("PRD.md", "SDD.md", "WORKFLOW.md", "README.md",
                 "pyproject.toml", "requirements.txt", ".env.example",
                 "Dockerfile", ".gitignore"):
        assert (ROOT / name).is_file(), name
    specs = list((ROOT / "specs").glob("*.md"))
    assert len(specs) == 10
    assert "```mermaid" in (ROOT / "SDD.md").read_text(encoding="utf-8")


def test_gitignore_reforcado():
    text = (ROOT / ".gitignore").read_text(encoding="utf-8")
    for pattern in (".env", "*.keystore", "*.jks", "*service-account*.json",
                    "credentials.json", "*.pem", "*.key"):
        assert pattern in text


def test_dockerfile_nao_root():
    text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "USER app" in text
    assert ":latest" not in text
