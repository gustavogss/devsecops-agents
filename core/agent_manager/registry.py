"""Registro explícito de todos os agentes (descoberta determinística)."""

from __future__ import annotations

from agents.observability.alerting.agent import AlertingAgent
from agents.observability.audit.agent import ObservabilityAuditAgent
from agents.observability.availability.agent import AvailabilityAgent
from agents.observability.incident_analysis.agent import IncidentAnalysisAgent
from agents.observability.logs.agent import LogsAgent
from agents.observability.metrics.agent import MetricsAgent
from agents.observability.orchestrator.agent import ObservabilityOrchestratorAgent
from agents.observability.performance.agent import PerformanceAgent
from agents.observability.reporting.agent import ObservabilityReportingAgent
from agents.observability.tracing.agent import TracingAgent
from agents.security.api_security.agent import ApiSecurityAgent
from agents.security.audit.agent import SecurityAuditAgent
from agents.security.compliance.agent import ComplianceAgent
from agents.security.container.agent import ContainerAgent
from agents.security.dast.agent import DastAgent
from agents.security.iac.agent import IacAgent
from agents.security.orchestrator.agent import SecurityOrchestratorAgent
from agents.security.remediation.agent import RemediationAgent
from agents.security.sast.agent import SastAgent
from agents.security.sca.agent import ScaAgent
from agents.security.secrets.agent import SecretsAgent
from agents.security.security_triage.agent import TriageAgent
from core.base import BaseAgent


def build_all_agents() -> list[BaseAgent]:
    """Instancia os 22 agentes (12 de segurança + 10 de observabilidade)."""
    return [
        SecurityOrchestratorAgent(),
        SastAgent(),
        ScaAgent(),
        SecretsAgent(),
        ContainerAgent(),
        IacAgent(),
        DastAgent(),
        ApiSecurityAgent(),
        TriageAgent(),
        RemediationAgent(),
        SecurityAuditAgent(),
        ComplianceAgent(),
        ObservabilityOrchestratorAgent(),
        MetricsAgent(),
        LogsAgent(),
        TracingAgent(),
        PerformanceAgent(),
        AvailabilityAgent(),
        AlertingAgent(),
        ObservabilityAuditAgent(),
        IncidentAnalysisAgent(),
        ObservabilityReportingAgent(),
    ]
