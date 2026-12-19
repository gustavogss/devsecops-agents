# Security Orchestrator Agent

## 1. Identificação

- **ID:** `security-orchestrator`
- **Nome:** Security Orchestrator Agent
- **Implementação:** `agent.py` neste diretório, contrato `core.base.BaseAgent`.

## 2. Objetivo

Coordenar os agentes de segurança, distribuir tarefas e consolidar resultados.

## 3. Responsabilidades

- Distribuir tarefas
- Acompanhar execuções
- Consolidar achados

## 4. Limites de atuação

- Não executa scans
- Não altera o gate
- Privilégio mínimo: somente as ferramentas e endpoints declarados.
- Ferramenta ausente ou integração desabilitada resulta em `SKIPPED`
  explícito — nunca em sucesso falso.

## 5. Entradas

- `ExecutionContext`
- `AppConfig`
- `ExecutionContext` validado (Pydantic) com configuração e achados prévios.

## 6. Saídas

- AgentResult consolidado
- `AgentResult` validado (status, achados, métricas, recomendações, erro).

## 7. Ferramentas autorizadas

nenhuma (lógica interna determinística). Comandos externos passam pela allowlist de
`core/security.py` (sem shell, com timeout); HTTP usa timeout e limite
de tamanho de resposta.

## 8. Dependências

demais agentes de segurança.

## 9. Regras de segurança

- Nenhum segredo no código ou na configuração: tokens somente via
  variável de ambiente/CI secret (`token_env`).
- Evidências e logs sanitizados (sem segredos nem PII desnecessária).
- A classificação da IA é recomendação fundamentada; o bloqueio é do
  Policy Engine determinístico. Sem autoaprovação de correções.

## 10. Critérios de execução

- Agente habilitado na configuração e dependências de coleta já executadas
  (ordem definida pelo Orchestrator).
- Integrações necessárias habilitadas; caso contrário, `SKIPPED` com motivo.

## 11. Critérios de conclusão

- `AgentResult` retornado dentro do contrato, com status
  `SUCCESS`/`PARTIAL`/`FAILED`/`SKIPPED`/`BLOCKED` e resumo auditável.

## 12. Tratamento de erros

- `ToolUnavailable` → `SKIPPED`; `IntegrationError` → `PARTIAL` com erro
  sanitizado; exceções inesperadas são isoladas pelo Execution Engine
  como `FAILED`, sem derrubar o pipeline. Timeout é obrigatório.

## 13. Evidências exigidas

- Achados normalizados (severidade, CWE/CVE/CVSS quando aplicável,
  localização, evidência redigida, fingerprint) e métricas coletadas,
  persistidos pelo Evidence Manager com hash SHA-256.

## 14. Testes automatizados

- Cobertura em `tests/` (registro, execução, parsers com fixtures,
  SKIPPED honesto, policy gates e segurança de execução).
