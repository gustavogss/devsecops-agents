---
name: false-positive-investigation
description: Avaliar evidências antes de descartar um achado.
---

# Investigação de falsos positivos (`false-positive-investigation`)

## Objetivo

Avaliar evidências antes de descartar um achado. Skill reutilizável, independente de agente: pode ser usada
pelos agentes do módulo ou diretamente via CLI/API.

## Entradas

- Finding com evidência/localização
- Configuração validada (`AppConfig`, Pydantic); segredos somente via
  variável de ambiente/CI secret.

## Saídas

- Classificação recomendada + justificativa
- `AgentResult`/`Finding` nos contratos de `core/models.py`.

## Ferramentas necessárias

`triagem determinística`. Integrações são ativáveis/
desativáveis por configuração; ferramenta ausente ou endpoint não
configurado resulta em `SKIPPED` explícito, nunca em sucesso falso.

## Instruções

1. Valide a configuração (`devsecops-agents validate-config <arquivo>`).
2. Habilite apenas as integrações necessárias (privilégio mínimo).
3. Execute o agente correspondente ou o pipeline.
4. Revise achados, triagem e decisão do Policy Engine antes de aprovar.
5. Preserve relatórios e evidências (hash SHA-256) para auditoria.

## Critérios de validação

- FP exige justificativa técnica
- Crítico/alto exige revisão humana
- Nenhum segredo/PII em logs, evidências ou relatórios.
- Críticos/altos confirmados ou em revisão bloqueiam o gate até
  resolução ou exceção formal aprovada.

## Exemplo

```bash
devsecops-agents run security-triage
```
