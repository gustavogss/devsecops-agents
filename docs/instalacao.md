# Instalação

## Requisitos

- Python 3.11 ou superior.
- Ferramentas externas opcionais conforme as integrações habilitadas
  (Semgrep/Opengrep, Trivy, Gitleaks, Checkov, Hadolint,
  Dependency-Check, ZAP) e serviços de observabilidade quando usados.

## Instalação local

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"     # desenvolvimento (testes, lint, API)
pip install .               # somente runtime
pip install ".[api]"        # runtime + API FastAPI
```

## Docker

```bash
docker build -t devsecops-agents .
docker run --rm devsecops-agents agents
```

A imagem usa usuário não-root e healthcheck da CLI.

## GitHub Actions

Copie `workflows/` para `.github/workflows/` do projeto-alvo (ou use
este repositório como submodule em `.devsecops-agents/`) e crie o
`devsecops.yaml` a partir de `examples/config.example.yaml`. Tokens
vão em **Settings → Secrets and variables → Actions**, referenciados
por `token_env` — nunca no YAML.
