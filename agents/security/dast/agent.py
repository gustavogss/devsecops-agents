"""DAST Agent: OWASP ZAP somente em alvo autorizado (dev/homologação)."""

from __future__ import annotations

import time
from urllib.parse import urlparse

from core.base import BaseAgent
from core.models import AgentMetadata, AgentResult, ExecutionContext
from integrations.base import IntegrationError, ToolUnavailable
from integrations.zap.adapter import ZapClient


def is_authorized(target_url: str, authorized_targets: list[str]) -> bool:
    """Autorização explícita por URL ou host; sem isso, nenhum teste dinâmico."""
    host = urlparse(target_url).netloc
    for allowed in authorized_targets:
        if allowed == target_url or allowed == host:
            return True
        if allowed.startswith(("http://", "https://")) and urlparse(allowed).netloc == host:
            return True
    return False


class DastAgent(BaseAgent):
    metadata = AgentMetadata(
        id="dast",
        name="DAST Agent",
        group="security",
        objective="Testes dinâmicos com OWASP ZAP em ambiente autorizado.",
        responsibilities=[
            "Spider e scan ativo (quando habilitado) via API do ZAP",
            "Coletar alertas normalizados com CWE",
        ],
        limits=[
            "Nunca executa sem alvo em authorized_targets",
            "Ambientes de produção exigem aprovação formal registrada",
            "Scan ativo é opt-in (options.active_scan)",
        ],
        inputs=["config.integrations[zap]", "config.authorized_targets"],
        outputs=["Finding[] do ZAP"],
        tools=["zap"],
        dependencies=[],
    )

    def execute(self, context: ExecutionContext) -> AgentResult:
        config = context.config
        zap_config = config.integration("zap")
        if not zap_config.enabled:
            return self.skipped("DAST: integração zap desabilitada na configuração")
        target_url = str(zap_config.options.get("target_url", ""))
        if not target_url:
            return self.skipped("DAST: defina integrations.zap.options.target_url")
        if not is_authorized(target_url, config.authorized_targets):
            return self.skipped(
                "DAST bloqueado: alvo não consta em authorized_targets "
                "(autorização explícita é obrigatória)"
            )
        try:
            client = ZapClient(zap_config)
            spider_id = client.spider(target_url)
            deadline = time.monotonic() + min(config.timeout_seconds, 600)
            while spider_id and client.scan_status("spider", spider_id) < 100:
                if time.monotonic() > deadline:
                    return self.partial("DAST: spider excedeu o tempo limite")
                time.sleep(2)
            if zap_config.options.get("active_scan"):
                scan_id = client.active_scan(target_url)
                while scan_id and client.scan_status("ascan", scan_id) < 100:
                    if time.monotonic() > deadline:
                        return self.partial("DAST: scan ativo excedeu o tempo limite")
                    time.sleep(5)
            result = client.alerts(target_url)
        except ToolUnavailable as exc:
            return self.skipped(f"DAST: {exc}")
        except IntegrationError as exc:
            return self.partial("DAST: falha de integração com o ZAP", error=str(exc))
        return self.success(
            f"DAST concluído em {target_url}: {len(result.findings)} alertas",
            findings=result.findings,
        )
