# PRD — DevSecOps Agent Framework: módulo Security & Observability

## Visão do produto

Um módulo modular de agentes automatizados de DevSecOps, AppSec,
auditoria de segurança e observabilidade, reutilizável em diferentes
projetos e provedores de CI/CD, independente da linguagem do projeto
analisado. É um **experimento técnico** de automação com agentes de IA —
não é uma aplicação em produção.

## Problema

Times pequenos precisam de SAST, SCA, secret scanning, auditoria de
container/IaC, DAST e observabilidade, mas cada ferramenta tem formato,
licença e operação próprios. Sem normalização, triagem e gate
determinístico, o resultado vira ruído: falsos positivos descartados sem
justificativa, críticos ignorados e nenhuma evidência auditável.

## Objetivos

- Normalizar achados de múltiplas ferramentas em um contrato único.
- Separar coleta (agentes/adaptadores), classificação (triagem) e
  decisão (Policy Engine determinístico).
- Produzir evidências com integridade e relatórios JSON/Markdown/SARIF.
- Integrar a pipelines CI/CD (GitHub Actions primeiro) por targets
  BUILD/DEVELOPMENT/HOMOLOGATION/PRODUCTION.
- Ser honesto sobre cobertura: ferramenta ausente = `SKIPPED`, nunca
  sucesso falso.

## Público-alvo

Desenvolvedores e times de plataforma/AppSec que querem automação de
segurança e observabilidade com ferramentas gratuitas/open source.

## Casos de uso

1. Gate de PR com SAST/SCA/secrets/container/IaC e triagem.
2. Auditoria pré-release com DAST autorizado e relatório consolidado.
3. Diagnóstico de incidente correlacionando métricas, logs e traces.
4. Auditoria de cobertura de observabilidade de um serviço.
5. Exportação de achados para DefectDojo/GitHub Code Scanning (SARIF).

## Requisitos funcionais

- 12 agentes de segurança e 10 de observabilidade com contrato comum.
- Adaptadores ativáveis/desativáveis por configuração validada.
- Triagem com deduplicação e classificações fundamentadas.
- Policy Engine com exceções formais e aprovação humana.
- Evidence Manager com hash SHA-256 e manifesto verificável.
- CLI (Typer), API opcional (FastAPI com token) e workflows reutilizáveis.
- 17 skills reutilizáveis documentadas.

## Requisitos não funcionais

- Python 3.11+, type hints, docstrings, PEP 8, SOLID, baixo acoplamento.
- Execução controlada: allowlist de comandos, sem shell, timeouts.
- Logs estruturados e sanitizados; sem segredos/PII desnecessária.
- Testes automatizados com cobertura mensurável; CI própria no GitHub.

## Requisitos de segurança

- OWASP Top 10 e API Top 10 como referência; CWE/CVE/CVSS nos achados.
- Nenhum segredo no código/configuração: só ambiente/CI secrets.
- DAST somente em alvos autorizados; produção exige aprovação humana.
- Sem autoaprovação: agente recomenda, humano aprova, policy decide.
- Proteção de dados (LGPD): minimização e sanitização de evidências.

## Restrições

- Ferramentas gratuitas/open source; licenças verificadas e documentadas.
- Integrações dependentes de infraestrutura/credencial são adaptadores
  com configuração de exemplo — não funcionam sem o serviço configurado.
- Sem acesso a ambientes externos sem autorização explícita.

## Critérios de aceitação

- Testes verdes, YAMLs válidos, contratos Pydantic validados.
- ZIP completo sem segredos, temporários ou estrutura vazia.
- Limites e integrações pendentes de configuração declarados no README.

## Escopo inicial

Core Engine, 22 agentes, adaptadores das ferramentas listadas, skills,
workflows GitHub Actions, rules/policies, PRD/SDD/specs e testes.

## Funcionalidades futuras

- Provedores adicionais de CI/CD (GitLab CI, Azure DevOps).
- Persistência de histórico de execuções e tendências.
- Agentes com IA generativa para investigação assistida (sempre com
  recomendação fundamentada e decisão determinística).
- Assinatura de evidências e atestados de proveniência (SLSA).
