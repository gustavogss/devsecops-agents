# Especificação da API opcional

## Autenticação

Header `X-API-Token` comparado em tempo constante com
`DEVSECOPS_API_TOKEN` do ambiente. Sem token configurado, endpoints
(exceto `/health`) respondem 503 — seguro por padrão.

## Endpoints

| Método | Rota | Descrição |
|---|---|---|
| GET | `/health` | Saúde do serviço |
| GET | `/agents` | Metadados dos 22 agentes |
| POST | `/config/validate` | Valida configuração (Pydantic) |
| POST | `/runs` | Executa um agente em alvo dentro da raiz permitida |
| POST | `/policy/evaluate` | Avalia achados contra a policy |

Alvos fora de `DEVSECOPS_ALLOWED_ROOT` são rejeitados (anti-traversal).
