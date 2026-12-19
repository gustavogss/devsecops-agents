# Policies — Critérios do quality gate

Policies são YAML validadas pelo contrato `PolicyConfig` (Pydantic) e
aplicadas pelo **Policy Engine determinístico**. Nenhum agente — com ou
sem IA — pode relaxar critérios em tempo de execução.

Regras de decisão:

- `CONFIRMED`/`NEEDS_REVIEW` em severidade bloqueante → **bloqueia**.
- `FALSE_POSITIVE` sem justificativa técnica (≥ 10 caracteres) → **bloqueia**.
- `ACCEPTED_RISK` sem exceção formal aprovada e vigente → **bloqueia**.
- `DUPLICATE` sem `duplicate_of` → **bloqueia**; com referência, é ignorado.
- `FIXED` é ignorado.
- CVSS acima de `max_cvss` e limites por severidade também bloqueiam.

Exceções formais (`ExceptionRecord`) exigem justificativa, aprovador,
referência de aprovação e validade opcional — ficam registradas como
evidência com hash.
