# Rules — Regras do projeto

As regras são **configuráveis, versionadas e verificáveis**: a fonte
machine-readable é `security-rules.yaml` e a aplicação acontece no
Policy Engine, nos agentes e nos workflows.

| Regra | Como é verificada |
|---|---|
| Secure by Design | Revisão de PR + SDD/specs atualizados |
| Least Privilege | `permissions: contents: read` nos workflows; allowlist de comandos |
| Defense in Depth | Camadas SAST/SCA/secrets/container/IaC/DAST independentes |
| Zero Trust | API com token obrigatório; DAST só com `authorized_targets` |
| OWASP Top 10 / API Top 10 | Mapeamento CWE nos achados; agente de API |
| CWE/CVE/CVSS | Contratos Pydantic validam formatos e faixas |
| OWASP SAMM | Auditoria de cobertura e maturidade (agentes de audit/compliance) |
| Dependências | SCA + Dependabot + licenças documentadas |
| Secrets | Secret scanning; `.gitignore` reforçado; rotação ao vazar |
| Containers/IaC | Hadolint/Trivy/Checkov + checagens internas |
| Rastreabilidade | Evidence Manager com SHA-256 e manifesto |
| LGPD | Sanitização de logs/evidências; minimização de dados |
| Aprovação humana | Environments protegidos; exceções formais com aprovador |
| Sem autoaprovação | Remediation só recomenda; gate é determinístico |
