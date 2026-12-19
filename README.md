# DevSecOps Agents — Security & Observability

Módulo de agentes automatizados especializados em **DevSecOps, AppSec,
auditoria de segurança e observabilidade**, em Python, parte do
**DevSecOps Agent Framework**. Experimento técnico de automação de
engenharia com agentes — não é uma aplicação em produção.

## O que ele faz

- **22 agentes**: 12 de segurança (orquestrador, SAST, SCA, secrets,
  container, IaC, DAST, API security, triagem, remediação, auditoria,
  compliance) e 10 de observabilidade (orquestrador, métricas, logs,
  tracing, performance, disponibilidade, alertas, auditoria, incidentes,
  relatórios) — cada um com `agent.md` de contrato completo.
- **Core Engine**: orquestração, registro de agentes, execução
  controlada (allowlist, sem shell, timeout), Policy Engine
  determinístico, evidências com SHA-256 e relatórios JSON/Markdown/SARIF.
- **Adaptadores** ativáveis por configuração: Semgrep/Opengrep, Bandit,
  Ruff, pip-audit, OWASP Dependency-Check, Trivy, Gitleaks, Checkov,
  Hadolint, OWASP ZAP, SonarQube Community, DefectDojo, Prometheus,
  Grafana, Loki, Jaeger, Alertmanager e OpenTelemetry.
- **17 skills** reutilizáveis, **13 workflows** reutilizáveis de GitHub
  Actions + pipeline por targets (BUILD/DEVELOPMENT/HOMOLOGATION/
  PRODUCTION), rules/policies versionadas, PRD, SDD e specs.

## Princípios

- A IA recomenda; **quem decide o gate é o Policy Engine determinístico**.
- Ferramenta ausente ou integração não configurada = **`SKIPPED`
  explícito**, nunca sucesso falso.
- Nenhum segredo no código/configuração: tokens só via ambiente/CI secret.
- DAST somente em alvos autorizados; remediação nunca altera código
  automaticamente; sem autoaprovação.
- Logs e evidências sanitizados (sem segredos/PII desnecessária).

## Instalação rápida

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"        # ou: pip install .
devsecops-agents agents        # lista os 22 agentes
```

## Uso

```bash
cp examples/config.example.yaml devsecops.yaml   # ajuste as integrações
devsecops-agents validate-config devsecops.yaml
devsecops-agents run security --config devsecops.yaml --target . --fail-on-gate
devsecops-agents run pipeline --config devsecops.yaml --target . --output reports/
devsecops-agents gate findings.json --policy policies/default.yaml
```

API opcional (FastAPI), com token obrigatório via ambiente:

```bash
pip install ".[api]"
DEVSECOPS_API_TOKEN=<defina-no-ambiente> uvicorn core.api:app
```

Docker (usuário não-root):

```bash
docker build -t devsecops-agents .
docker run --rm devsecops-agents agents
```

## Estrutura

```text
core/            Core Engine (modelos, segurança, orquestração, policy, evidências, relatórios, CLI, API)
agents/          12 agentes de segurança + 10 de observabilidade (código + agent.md)
integrations/    Adaptadores e parsers das ferramentas
skills/          17 skills reutilizáveis (SKILL.md)
workflows/       Workflows reutilizáveis de GitHub Actions
.github/         CI do próprio módulo + workflows + Dependabot
policies/        Critérios do quality gate (YAML validado)
rules/           Regras técnicas e operacionais
specs/           Especificações técnicas
docs/            Instalação, execução, configuração, arquitetura, segurança, licenças
examples/        Configuração de exemplo e projeto-alvo sintético
tests/           Testes automatizados (Pytest)
PRD.md · SDD.md · WORKFLOW.md
```

## Limites honestos

- Integrações que dependem de infraestrutura/credencial (ZAP,
  SonarQube, DefectDojo, Prometheus, Loki, Jaeger, Alertmanager,
  Grafana) têm adaptador implementado e configuração de exemplo, mas só
  funcionam com o serviço configurado e token no ambiente — sem isso,
  o agente reporta `SKIPPED`.
- Scanners externos (Semgrep, Trivy, Gitleaks, Checkov, Hadolint,
  Dependency-Check) precisam estar instalados no ambiente/CI; os
  parsers são testados com fixtures dos formatos reais.
- A triagem classifica por regras determinísticas e evidências; a
  investigação assistida por IA generativa é trabalho futuro e, quando
  existir, continuará apenas recomendando — a decisão é da policy.
- DAST e produção exigem autorização/aprovação humana registradas.

## Documentação

- [Instalação](docs/instalacao.md) · [Execução](docs/execucao.md) ·
  [Configuração](docs/configuracao.md) · [Arquitetura](docs/arquitetura.md) ·
  [Segurança](docs/seguranca.md) ·
  [Ferramentas e licenças](docs/ferramentas-e-licencas.md)
- [PRD](PRD.md) · [SDD](SDD.md) · [WORKFLOW](WORKFLOW.md) · [Specs](specs/)

## Testes

```bash
pytest --cov=core --cov=agents --cov=integrations
ruff check core agents integrations adapters providers tests
```
