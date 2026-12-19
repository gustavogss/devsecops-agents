# Arquitetura

Resumo executivo do SDD: domínio/contratos no centro (`core/models.py`),
agentes especializados dependentes de adaptadores, interface (CLI/API/
workflows) fora do domínio, decisão de gate determinística e evidências
com integridade.

Decisões relevantes:

- **Estrutura literal do prompt** (`core/`, `agents/`, `integrations/`,
  `skills/`, `workflows/`, `policies/`, `rules/`, `specs/`) mantida por
  ser clara e navegável; pacotes Python são esses diretórios.
- **Sem dependência de IA generativa no núcleo**: triagem e correlação
  são determinísticas e auditáveis; IA futura apenas recomenda.
- **HTTP com biblioteca padrão** (urllib) nos adaptadores: menos
  dependências, timeout e limite de resposta explícitos.
- **SKIPPED honesto** como cidadão de primeira classe do contrato.

Diagramas e detalhes em `SDD.md`; especificações em `specs/`.
