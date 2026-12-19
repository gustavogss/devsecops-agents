# Especificação de segurança

## Referências

OWASP Top 10, OWASP API Security Top 10, CWE, CVE, CVSS, OWASP SAMM.

## Controles

- Sanitização de segredos/PII em logs, evidências e relatórios.
- Allowlist de comandos, sem shell, timeouts, anti path-traversal.
- API com token via ambiente e comparação em tempo constante.
- DAST somente com `authorized_targets`; scan ativo opt-in.
- Remediação somente recomenda; sem autoaprovação.
- `.gitignore` reforçado (`.env`, chaves, keystores, service accounts).
