# Configuração

A configuração é YAML validada por Pydantic (`core/models.py`). Veja
`examples/config.example.yaml` comentado.

## Seções

- `project`: nome, `target_path`, ambiente.
- `integrations.<nome>`: `enabled`, `endpoint`, `token_env`, `options`.
- `observability`: URLs e limiares (p95, erros, CPU, memória).
- `policy`: critérios do gate (ver `policies/README.md`).
- `authorized_targets`: alvos permitidos para DAST (URL ou host).
- `enabled_agents`/`disabled_agents`: seleção de agentes.
- `timeout_seconds`, `output_dir`.

## Segredos

Nunca no YAML: `token_env` guarda apenas o **nome** da variável de
ambiente/CI secret. A validação rejeita chaves de segredo em `options`
e credenciais embutidas em endpoints. `.env.example` lista os nomes.
