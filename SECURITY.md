# Política de Segurança

Este é um experimento técnico (não é aplicação em produção).

## Divulgação responsável

Encontrou uma vulnerabilidade neste módulo? Não abra issue pública com
detalhes exploráveis. Envie um relato privado ao mantenedor do repositório
descrevendo impacto, reprodução mínima e versão/commit afetado.

## Princípios

- Nenhum segredo no código: tokens apenas via variável de ambiente/CI secret.
- DAST somente em alvos com autorização explícita registrada.
- Agentes nunca alteram código nem aprovam as próprias correções.
- O quality gate é determinístico (Policy Engine), não decidido por IA.
