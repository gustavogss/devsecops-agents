---
name: secret-detection
description: Encontrar credenciais no código/histórico sem expor valores.
---

# Detecção de segredos expostos (`secret-detection`)

## Objetivo

Encontrar credenciais no código/histórico sem expor valores. Skill reutilizável, independente de agente: pode ser usada
pelos agentes do módulo ou diretamente via CLI/API.

## Entradas

- target_path
- Configuração validada (`AppConfig`, Pydantic); segredos somente via
  variável de ambiente/CI secret.

## Saídas

- Finding[] redigidos (CWE-798)
- `AgentResult`/`Finding` nos contratos de `core/models.py`.

## Ferramentas necessárias

`gitleaks`, `scanner interno de padrões`. Integrações são ativáveis/
desativáveis por configuração; ferramenta ausente ou endpoint não
configurado resulta em `SKIPPED` explícito, nunca em sucesso falso.

## Instruções

1. Valide a configuração (`devsecops-agents validate-config <arquivo>`).
2. Habilite apenas as integrações necessárias (privilégio mínimo).
3. Execute o agente correspondente ou o pipeline.
4. Revise achados, triagem e decisão do Policy Engine antes de aprovar.
5. Preserve relatórios e evidências (hash SHA-256) para auditoria.

## Critérios de validação

- Nenhum valor de segredo em achados/logs
- Placeholders de exemplo ignorados
- Nenhum segredo/PII em logs, evidências ou relatórios.
- Críticos/altos confirmados ou em revisão bloqueiam o gate até
  resolução ou exceção formal aprovada.

## Exemplo

```bash
devsecops-agents run secrets --target .
```
