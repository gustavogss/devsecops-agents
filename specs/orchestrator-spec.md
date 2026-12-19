# Especificação do Orchestrator

## Ordem de execução

Segurança: coletores (`sast`, `sca`, `secrets`, `container`, `iac`,
`api-security`, `dast`) → `security-triage` → `remediation` →
`compliance` → `security-audit`.

Observabilidade: coletores (`metrics`, `logs`, `tracing`,
`performance`, `availability`, `alerting`) → `observability-audit` →
`incident-analysis` → `observability-reporting`.

## Comunicação

`ExecutionContext` compartilhado (achados, resultados, metadados).
Agentes desabilitados na configuração retornam `SKIPPED` registrado.
