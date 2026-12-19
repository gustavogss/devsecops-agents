---
name: sca-analysis
description: Identificar dependências vulneráveis, CVEs e versões corrigidas.
---

# Análise de composição de software (SCA) (`sca-analysis`)

## Objetivo

Identificar dependências vulneráveis, CVEs e versões corrigidas. Skill reutilizável, independente de agente: pode ser usada
pelos agentes do módulo ou diretamente via CLI/API.

## Entradas

- target_path
- requirements/manifesto
- integrações SCA
- Configuração validada (`AppConfig`, Pydantic); segredos somente via
  variável de ambiente/CI secret.

## Saídas

- Finding[] com CVE/CVSS
- recomendação de atualização
- `AgentResult`/`Finding` nos contratos de `core/models.py`.

## Ferramentas necessárias

`pip-audit`, `dependency-check`, `trivy`. Integrações são ativáveis/
desativáveis por configuração; ferramenta ausente ou endpoint não
configurado resulta em `SKIPPED` explícito, nunca em sucesso falso.

## Instruções

1. Valide a configuração (`devsecops-agents validate-config <arquivo>`).
2. Habilite apenas as integrações necessárias (privilégio mínimo).
3. Execute o agente correspondente ou o pipeline.
4. Revise achados, triagem e decisão do Policy Engine antes de aprovar.
5. Preserve relatórios e evidências (hash SHA-256) para auditoria.

## Critérios de validação

- CVE/CVSS preservados
- Versão corrigida indicada quando existe
- Nenhum segredo/PII em logs, evidências ou relatórios.
- Críticos/altos confirmados ou em revisão bloqueiam o gate até
  resolução ou exceção formal aprovada.

## Exemplo

```bash
devsecops-agents run sca --target .
```
