# Especificação do Policy Engine

## Decisão determinística

Ver `policies/README.md`. Resumo: severidade bloqueante +
`CONFIRMED`/`NEEDS_REVIEW` bloqueia; `FALSE_POSITIVE` sem
justificativa bloqueia; `ACCEPTED_RISK` sem exceção formal vigente
bloqueia; `DUPLICATE` sem referência bloqueia; CVSS e limites por
severidade bloqueiam. A IA não altera critérios.

## Exceções

`ExceptionRecord`: fingerprint, justificativa, aprovador, referência
de aprovação e validade. Exceções são evidências com hash.
