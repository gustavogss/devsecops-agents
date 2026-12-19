---
name: security-reporting
description: Gerar relatórios JSON, Markdown e SARIF com evidências.
---

# Relatórios de segurança (`security-reporting`)

## Objetivo

Gerar relatórios JSON, Markdown e SARIF com evidências. Skill reutilizável, independente de agente: pode ser usada
pelos agentes do módulo ou diretamente via CLI/API.

## Entradas

- AgentResult[]
- GateDecision
- Configuração validada (`AppConfig`, Pydantic); segredos somente via
  variável de ambiente/CI secret.

## Saídas

- devsecops-report.json/.md/.sarif
- `AgentResult`/`Finding` nos contratos de `core/models.py`.

## Ferramentas necessárias

`reporting engine`, `evidence manager`. Integrações são ativáveis/
desativáveis por configuração; ferramenta ausente ou endpoint não
configurado resulta em `SKIPPED` explícito, nunca em sucesso falso.

## Instruções

1. Valide a configuração (`devsecops-agents validate-config <arquivo>`).
2. Habilite apenas as integrações necessárias (privilégio mínimo).
3. Execute o agente correspondente ou o pipeline.
4. Revise achados, triagem e decisão do Policy Engine antes de aprovar.
5. Preserve relatórios e evidências (hash SHA-256) para auditoria.

## Critérios de validação

- SARIF 2.1.0 válido
- Hashes de evidência verificáveis
- Nenhum segredo/PII em logs, evidências ou relatórios.
- Críticos/altos confirmados ou em revisão bloqueiam o gate até
  resolução ou exceção formal aprovada.

## Exemplo

```bash
devsecops-agents run pipeline --output reports/
```
