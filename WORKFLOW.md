# WORKFLOW — Processo de desenvolvimento e manutenção

## Princípios

- Desenvolvimento incremental: uma funcionalidade por vez.
- Testes antes da integração; documentação junto com o código.
- Commits pequenos e rastreáveis; Pull Requests com revisão humana.
- Quality gates determinísticos (Policy Engine), sem autoaprovação.

## Fluxo por mudança

1. **Planejar**: issue/PR descreve objetivo, impacto e critérios.
2. **Implementar**: código + `agent.md`/skill/spec quando aplicável.
3. **Testar**: unitários e de integração com fixtures sintéticas.
4. **Verificar**: `ruff check`, `pytest`, SAST/SCA/secrets do próprio módulo.
5. **Revisar**: code review humano; segurança revisa mudanças sensíveis.
6. **Integrar**: CI verde (testes, lint, Bandit, pip-audit, secret scan,
   validação de YAML) e gate aprovado.
7. **Documentar**: README/specs/docs em pt-BR atualizados.

## Targets de pipeline

| Target | Conteúdo |
|---|---|
| 01 BUILD | Qualidade, SAST, SCA, secrets, container, IaC, triagem, gate |
| 02 DEVELOPMENT | Deploy dev, testes de integração/API, health checks |
| 03 HOMOLOGATION | DAST autorizado, API security, auditoria, performance, observabilidade |
| 04 PRODUCTION | Liberação controlada (environment protegido), monitoramento, evidências |

## Manutenção

- Dependabot semanal (pip, GitHub Actions, Docker).
- Revisão de licenças ao adicionar/atualizar ferramentas.
- Policies e rules versionadas; mudanças passam por PR.
- Fixtures de parsers atualizadas quando o formato da ferramenta mudar.
