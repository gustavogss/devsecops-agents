"""Compliance Agent: políticas, regras versionadas e rastreabilidade."""

from __future__ import annotations

from pathlib import Path

from core.base import BaseAgent
from core.models import AgentMetadata, AgentResult, ExecutionContext, Severity


class ComplianceAgent(BaseAgent):
    metadata = AgentMetadata(
        id="compliance",
        name="Compliance Agent",
        group="security",
        objective="Verificar políticas/requisitos e a rastreabilidade das evidências.",
        responsibilities=[
            "Conferir rules/ e policies/ versionadas no projeto",
            "Conferir critérios mínimos do gate e autorização de DAST",
        ],
        limits=["Não substitui auditoria jurídica/de conformidade formal"],
        inputs=["target_path", "config.policy", "config.authorized_targets"],
        outputs=["Finding[] de conformidade"],
        tools=[],
        dependencies=[],
    )

    def execute(self, context: ExecutionContext) -> AgentResult:
        target: Path = context.target_path
        findings = []
        checks = {
            "rules": (target / "rules").is_dir(),
            "policies": (target / "policies").is_dir(),
            "gitignore": (target / ".gitignore").is_file(),
            "env_example": (target / ".env.example").is_file(),
            "security_md": (target / "SECURITY.md").is_file(),
        }
        labels = {
            "rules": ("Diretório rules/ ausente", Severity.MEDIUM,
                      "Versione as regras de segurança do projeto em rules/."),
            "policies": ("Diretório policies/ ausente", Severity.MEDIUM,
                         "Versione as policies do gate em policies/."),
            "gitignore": (".gitignore ausente", Severity.HIGH,
                          "Adicione .gitignore bloqueando .env, chaves e keystores."),
            "env_example": (".env.example ausente", Severity.LOW,
                            "Documente variáveis sem valores reais em .env.example."),
            "security_md": ("SECURITY.md ausente", Severity.LOW,
                            "Publique a política de divulgação responsável."),
        }
        for key, present in checks.items():
            if not present:
                title, severity, recommendation = labels[key]
                findings.append(
                    self.finding(
                        title, severity=severity, rule_id=f"compliance-{key}",
                        recommendation=recommendation,
                    )
                )
        block = {s.value for s in context.config.policy.block_severities}
        if "CRITICAL" not in block:
            findings.append(
                self.finding(
                    "Policy não bloqueia severidade CRITICAL",
                    severity=Severity.HIGH,
                    rule_id="compliance-policy-critical",
                    recommendation="Inclua CRITICAL (e HIGH) em block_severities.",
                )
            )
        zap = context.config.integration("zap")
        if zap.enabled and not context.config.authorized_targets:
            findings.append(
                self.finding(
                    "DAST habilitado sem alvos autorizados registrados",
                    severity=Severity.HIGH,
                    rule_id="compliance-dast-authorization",
                    recommendation="Registre authorized_targets antes de qualquer DAST.",
                )
            )
        return self.success(
            f"Compliance: {sum(checks.values())}/{len(checks)} verificações estruturais "
            f"presentes, {len(findings)} lacunas",
            findings=findings,
            metrics={f"check_{k}": float(v) for k, v in checks.items()},
        )
