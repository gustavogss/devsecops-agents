"""Observability Report Agent: consolida e grava relatórios técnicos."""

from __future__ import annotations

from core.base import BaseAgent
from core.models import AgentMetadata, AgentResult, ExecutionContext
from core.policy_engine.engine import PolicyEngine
from core.reporting_engine.reporting import write_reports


class ObservabilityReportingAgent(BaseAgent):
    metadata = AgentMetadata(
        id="observability-reporting",
        name="Observability Report Agent",
        group="observability",
        objective="Consolidar resultados e produzir relatórios de observabilidade.",
        responsibilities=[
            "Gerar relatórios JSON, Markdown e SARIF da execução",
            "Incluir a decisão do quality gate",
        ],
        limits=["Grava apenas dentro do diretório de saída configurado"],
        inputs=["context.results", "context.output_dir"],
        outputs=["Arquivos de relatório"],
        tools=[],
        dependencies=["observability-audit", "incident-analysis"],
    )

    def execute(self, context: ExecutionContext) -> AgentResult:
        if not context.results:
            return self.skipped("Reporting: nenhum resultado para consolidar")
        gate = PolicyEngine(context.config.policy).evaluate(context.findings)
        files = write_reports(
            list(context.results), context.output_dir, gate,
            basename="observability-report",
        )
        result = self.success(
            f"Relatórios gerados: {', '.join(str(p) for p in files.values())}",
            metrics={"report_files": float(len(files))},
        )
        result.evidence_paths = [str(p) for p in files.values()]
        return result
