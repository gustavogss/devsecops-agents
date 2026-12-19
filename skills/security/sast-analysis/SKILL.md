---
name: sast-analysis
description: Executar scanners SAST e normalizar achados com CWE e localização.
---

# Análise estática de código (SAST) (`sast-analysis`)

## Objetivo

Executar scanners SAST e normalizar achados com CWE e localização. Skill reutilizável, independente de agente: pode ser usada
pelos agentes do módulo ou diretamente via CLI/API.

## Entradas

- target_path
- integrações semgrep/bandit/ruff/sonarqube habilitadas
- Configuração validada (`AppConfig`, Pydantic); segredos somente via
  variável de ambiente/CI secret.

## Saídas

- Finding[] normalizados
- status SKIPPED honesto sem ferramenta
- `AgentResult`/`Finding` nos contratos de `core/models.py`.

## Ferramentas necessárias

`semgrep/opengrep`, `bandit`, `ruff`, `sonarqube`. Integrações são ativáveis/
desativáveis por configuração; ferramenta ausente ou endpoint não
configurado resulta em `SKIPPED` explícito, nunca em sucesso falso.

## Instruções

1. Valide a configuração (`devsecops-agents validate-config <arquivo>`).
2. Habilite apenas as integrações necessárias (privilégio mínimo).
3. Execute o agente correspondente ou o pipeline.
4. Revise achados, triagem e decisão do Policy Engine antes de aprovar.
5. Preserve relatórios e evidências (hash SHA-256) para auditoria.

## Critérios de validação

- Achados têm regra, severidade e localização
- Ferramenta ausente não vira sucesso
- Nenhum segredo/PII em logs, evidências ou relatórios.
- Críticos/altos confirmados ou em revisão bloqueiam o gate até
  resolução ou exceção formal aprovada.

## Exemplo

```bash
devsecops-agents run sast --config examples/config.example.yaml
```
