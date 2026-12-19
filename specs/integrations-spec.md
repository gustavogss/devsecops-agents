# Especificação das integrações

## Adaptadores

Cada ferramenta tem `integrations/<nome>/adapter.py` com parser do
formato real (JSON/XML) e execução via allowlist ou cliente HTTP com
timeout/limite de resposta/token via ambiente.

## Ativação

`integrations.<nome>.enabled` no YAML; `endpoint` e `token_env` quando
aplicável; `options` sem segredos (rejeitados na validação).

## Falhas

Ferramenta ausente/desabilitada → `ToolUnavailable` → `SKIPPED`/
`PARTIAL`. Erro de rede/formato → `IntegrationError` → `PARTIAL`.
Licenças em `docs/ferramentas-e-licencas.md`.
