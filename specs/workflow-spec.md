# Especificação dos workflows

## Workflows reutilizáveis

13 workflows `workflow_call` (SAST, SCA, secrets, container, IaC, DAST,
triagem, auditoria, métricas, logs, performance, auditoria de
observabilidade e pipeline), com `permissions: contents: read`,
artifacts de relatórios e inputs de configuração/alvo/framework.

## Pipeline por targets

01 BUILD (paralelo + gate) → 02 DEVELOPMENT → 03 HOMOLOGATION →
04 PRODUCTION, com `needs`, environments protegidos e sem jobs
redundantes. Deploy de cada target é ponto de extensão do projeto.
