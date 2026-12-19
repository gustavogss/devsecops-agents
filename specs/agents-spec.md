# Especificação dos agentes

## Contrato comum

Todo agente implementa `core.base.BaseAgent` com `AgentMetadata`
(id, nome, grupo, objetivo, responsabilidades, limites, entradas,
saídas, ferramentas, dependências) e `execute(context) -> AgentResult`.
Cada agente possui `agent.md` com os 14 itens do contrato.

## Agentes de segurança (12)

`security-orchestrator`, `sast`, `sca`, `secrets`, `container`, `iac`,
`dast`, `api-security`, `security-triage`, `remediation`,
`security-audit`, `compliance`.

## Agentes de observabilidade (10)

`observability-orchestrator`, `metrics`, `logs`, `tracing`,
`performance`, `availability`, `alerting`, `observability-audit`,
`incident-analysis`, `observability-reporting`.

## Status e semântica

`SUCCESS` (executou), `PARTIAL` (executou com falhas/ignorações),
`FAILED` (erro/timeout), `SKIPPED` (ferramenta ausente, integração
desabilitada ou sem autorização — nunca sucesso falso), `BLOCKED`.

## Classificações de triagem

`CONFIRMED`, `FALSE_POSITIVE` (justificativa obrigatória),
`NEEDS_REVIEW`, `DUPLICATE` (com `duplicate_of`), `ACCEPTED_RISK`
(exceção formal), `FIXED`.
