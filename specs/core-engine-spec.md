# Especificação do Core Engine

## Componentes

Orchestrator, Agent Manager, Execution Engine, Policy Engine,
Evidence Manager e Reporting Engine (ver SDD).

## Execução controlada

- Allowlist de binários (`core/security.py`), sem shell, timeout
  obrigatório, ambiente mínimo, saída truncada e sanitizada.
- Timeout por agente via Execution Engine; erro isolado vira `FAILED`.
- Coletores podem rodar em paralelo com contextos filhos.

## Validação

Entradas e saídas validadas por Pydantic (`core/models.py`):
configuração, achados, resultados, policies e exceções. Segredos em
`options` são rejeitados; endpoints com credencial embutida também.
