# Execução

```bash
devsecops-agents agents                              # lista agentes
devsecops-agents agents --group security             # filtra por grupo
devsecops-agents validate-config devsecops.yaml      # valida sem executar
devsecops-agents run sast --config devsecops.yaml --target .
devsecops-agents run security --config devsecops.yaml --target . --fail-on-gate
devsecops-agents run observability --config devsecops.yaml
devsecops-agents run pipeline --config devsecops.yaml --target . --parallel
devsecops-agents gate findings.json --policy policies/production.yaml
devsecops-agents report reports/devsecops-report.json --output reports/
```

Exit codes: `0` sucesso/gate aprovado; `2` configuração inválida ou
gate bloqueado (com `--fail-on-gate`/`gate`).

Saídas em `--output` (padrão `reports/`): `devsecops-report.json`,
`.md`, `.sarif` e `evidence/` com manifesto SHA-256.

API opcional:

```bash
pip install ".[api]"
DEVSECOPS_API_TOKEN=<ambiente> DEVSECOPS_ALLOWED_ROOT=/srv/projetos \
  uvicorn core.api:app --host 127.0.0.1 --port 8000
```
