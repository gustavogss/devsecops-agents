"""Availability Agent: health checks HTTP com retentativas."""

from __future__ import annotations

from agents.common import http_probe
from core.base import BaseAgent
from core.models import AgentMetadata, AgentResult, ExecutionContext, Severity


class AvailabilityAgent(BaseAgent):
    metadata = AgentMetadata(
        id="availability",
        name="Availability Agent",
        group="observability",
        objective="Verificar disponibilidade e comportamento de recuperação.",
        responsibilities=[
            "Executar health checks configurados",
            "Medir latência e detectar indisponibilidade",
        ],
        limits=["Somente GET em URLs configuradas pelo operador"],
        inputs=["config.observability.health_urls"],
        outputs=["Métricas de disponibilidade + Finding[]"],
        tools=["http-probe"],
        dependencies=[],
    )

    def execute(self, context: ExecutionContext) -> AgentResult:
        urls = context.config.observability.health_urls
        if not urls:
            return self.skipped(
                "Availability: nenhuma health URL configurada (observability.health_urls)"
            )
        findings = []
        up = 0
        latencies: list[float] = []
        for url in urls:
            status, latency, error = http_probe(url)
            attempts = 1
            while status == 0 and attempts < 3:
                status, latency, error = http_probe(url)
                attempts += 1
            latencies.append(latency)
            if 200 <= status < 400:
                up += 1
                if latency > 2.0:
                    findings.append(
                        self.finding(
                            f"Health check lento: {url}",
                            severity=Severity.MEDIUM, tool="http-probe",
                            rule_id="availability-slow-health",
                            evidence=f"status={status} latência={latency:.2f}s",
                            recommendation="Investigue dependências do endpoint de saúde.",
                        )
                    )
            else:
                findings.append(
                    self.finding(
                        f"Serviço indisponível: {url}",
                        severity=Severity.CRITICAL, tool="http-probe",
                        rule_id="availability-down",
                        evidence=f"status={status} erro={error} tentativas={attempts}",
                        recommendation="Acione o runbook de indisponibilidade.",
                    )
                )
        ratio = up / len(urls)
        return self.success(
            f"Availability: {up}/{len(urls)} endpoints saudáveis",
            findings=findings,
            metrics={
                "availability_ratio": ratio,
                "avg_latency_seconds": sum(latencies) / len(latencies) if latencies else 0.0,
            },
        )
