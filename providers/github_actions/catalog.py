"""Catálogo dos workflows reutilizáveis e configuração do Dependabot."""

from __future__ import annotations

REUSABLE_WORKFLOWS = [
    "security-sast.yml",
    "security-sca.yml",
    "security-secrets.yml",
    "security-container.yml",
    "security-iac.yml",
    "security-dast.yml",
    "security-triage.yml",
    "security-audit.yml",
    "observability-metrics.yml",
    "observability-logs.yml",
    "observability-performance.yml",
    "observability-audit.yml",
    "security-observability-pipeline.yml",
]


def dependabot_config() -> dict:
    """Configuração recomendada do Dependabot (pip + github-actions + docker)."""
    return {
        "version": 2,
        "updates": [
            {
                "package-ecosystem": ecosystem,
                "directory": "/",
                "schedule": {"interval": "weekly"},
                "open-pull-requests-limit": 5,
            }
            for ecosystem in ("pip", "github-actions", "docker")
        ],
    }
