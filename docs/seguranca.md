# Segurança do módulo

- **Execução controlada**: allowlist de binários, `subprocess` sem
  shell, ambiente mínimo, timeout e truncamento de saída.
- **Sanitização**: segredos (tokens, chaves, senhas) e PII (e-mail, CPF)
  redigidos de logs, evidências, relatórios e erros.
- **Caminhos**: anti path-traversal em entradas/saídas e na API
  (`DEVSECOPS_ALLOWED_ROOT`).
- **API**: token obrigatório via ambiente, comparação em tempo
  constante, 503 seguro sem token.
- **DAST**: bloqueado sem autorização registrada; scan ativo opt-in.
- **Gate determinístico**: IA não altera critérios; exceções formais
  com aprovador e validade; sem autoaprovação.
- **Supply chain**: Dependabot, SCA e secret scanning do próprio
  módulo no CI; licenças documentadas e revisadas.
- **Dados (LGPD)**: minimização; evidências sem PII desnecessária;
  retenção definida pelo operador (artifacts com `retention-days`).
