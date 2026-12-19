---
name: dast-analysis
description: Executar OWASP ZAP somente em alvo autorizado.
---

# Análise dinâmica (DAST) (`dast-analysis`)

## Objetivo

Executar OWASP ZAP somente em alvo autorizado. Skill reutilizável, independente de agente: pode ser usada
pelos agentes do módulo ou diretamente via CLI/API.

## Entradas

- endpoint do ZAP
- target_url em authorized_targets
- Configuração validada (`AppConfig`, Pydantic); segredos somente via
  variável de ambiente/CI secret.

## Saídas

- Finding[] do ZAP com CWE
- `AgentResult`/`Finding` nos contratos de `core/models.py`.

## Ferramentas necessárias

`zap`. Integrações são ativáveis/
desativáveis por configuração; ferramenta ausente ou endpoint não
configurado resulta em `SKIPPED` explícito, nunca em sucesso falso.

## Instruções

1. Valide a configuração (`devsecops-agents validate-config <arquivo>`).
2. Habilite apenas as integrações necessárias (privilégio mínimo).
3. Execute o agente correspondente ou o pipeline.
4. Revise achados, triagem e decisão do Policy Engine antes de aprovar.
5. Preserve relatórios e evidências (hash SHA-256) para auditoria.

## Critérios de validação

- Autorização explícita registrada
- Scan ativo opt-in
- Nenhum segredo/PII em logs, evidências ou relatórios.
- Críticos/altos confirmados ou em revisão bloqueiam o gate até
  resolução ou exceção formal aprovada.

## Exemplo

```bash
devsecops-agents run dast --config homologacao.yaml
```
