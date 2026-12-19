# Ferramentas, licenças e limitações gratuitas

Licenças verificadas em dezembro de 2026 nas páginas/repositórios
oficiais e fontes de licenciamento. **Confira sempre a licença da
versão exata adotada** — termos mudam (ex.: regras do Semgrep e
analisadores do SonarQube). Nenhuma versão específica é afirmada aqui
sem confirmação; fixe versões no seu ambiente/CI.

| Ferramenta | Uso | Licença | Limitações do gratuito |
|---|---|---|---|
| Semgrep Community Edition | SAST | Engine LGPL-2.1; regras mantidas sob Semgrep Rules License v1.0 (não open source) | Taint intra-função; regras oficiais com restrição de uso |
| Opengrep | SAST | LGPL-2.1 | Fork do Semgrep CE; sem conjunto de regras próprio |
| Bandit | SAST Python | Apache-2.0 | Somente Python |
| Ruff | Qualidade/lint | MIT | Não substitui SAST profundo |
| OWASP Dependency-Check | SCA | Apache-2.0 | Pesado (Java + base NVD); atualização da base pode exigir chave da NVD |
| pip-audit | SCA Python | Apache-2.0 | Somente ecossistema Python; consulta base de vulnerabilidades |
| Trivy | SCA/container/IaC/secrets | Apache-2.0 | Fixe a versão da action/binário e verifique proveniência |
| Gitleaks | Secrets | MIT (CLI); a GitHub Action oficial exige chave de licença gratuita para organizações | Projeto em manutenção (correções de segurança) |
| Checkov | IaC | Apache-2.0 | Volume de políticas exige ajuste de ruído |
| Hadolint | Dockerfile | GPL-3.0 | Invocar como binário externo; não embutir o código |
| OWASP ZAP | DAST | Apache-2.0 | Exige ambiente autorizado e autenticação configurada |
| SonarQube Community Build | Qualidade/SAST | Binários LGPL-3.0; analisadores sob SSALv1 desde 2024-11-29 | Sem análise de branch/PR nem taint avançado (comercial) |
| DefectDojo | Gestão de achados | BSD-3-Clause (open core) | Recursos Pro são comerciais |
| GitHub Dependabot | Atualização de dependências | Serviço do GitHub (termos da plataforma) | Depende do plano/repositório |
| Prometheus | Métricas | Apache-2.0 | Retenção/escala são responsabilidade do operador |
| Alertmanager | Alertas | Apache-2.0 | — |
| Grafana | Dashboards | AGPL-3.0 (core) | Enterprise é comercial; obrigações AGPL ao modificar/distribuir |
| Loki | Logs | AGPL-3.0 (core) | Idem Grafana |
| Jaeger | Traces | Apache-2.0 | Backend de armazenamento à parte |
| OpenTelemetry | Instrumentação | Apache-2.0 | Coletor/backend à parte |

## Imagens oficiais

Prometheus, Alertmanager, Grafana, Loki, Jaeger, ZAP, Trivy e
SonarQube publicam imagens oficiais nos registros dos projetos. Fixe
tag/digest, verifique assinatura/proveniência quando disponível e
execute como usuário não-root sempre que a imagem permitir.
