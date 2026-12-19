# SDD — Software Design Document

## Arquitetura geral

Arquitetura modular em camadas: domínio/contratos no centro,
adaptadores de ferramentas na borda, interface (CLI/API/workflows)
fora do domínio. Agentes dependem de contratos e adaptadores — nunca
diretamente de implementações de ferramentas.

```mermaid
flowchart TB
    subgraph Interface
        CLI[CLI Typer]
        API[API FastAPI opcional]
        GHA[GitHub Actions]
    end
    subgraph Core
        ORC[Orchestrator]
        AM[Agent Manager]
        EE[Execution Engine]
        PE[Policy Engine]
        EM[Evidence Manager]
        RE[Reporting Engine]
    end
    subgraph Agentes
        SEC[12 agentes de segurança]
        OBS[10 agentes de observabilidade]
    end
    subgraph Adaptadores
        TOOLS[Semgrep/Bandit/Ruff/pip-audit/Trivy/Gitleaks/Checkov/Hadolint/ZAP]
        OBSAPI[Prometheus/Loki/Jaeger/Alertmanager/Grafana]
    end
    CLI --> ORC
    API --> ORC
    GHA --> CLI
    ORC --> AM
    ORC --> EE
    EE --> SEC
    EE --> OBS
    SEC --> TOOLS
    OBS --> OBSAPI
    SEC --> PE
    OBS --> RE
    PE --> EM
    RE --> EM
```

## Componentes e responsabilidades

| Componente | Responsabilidade |
|---|---|
| `core/models.py` | Contratos Pydantic (Finding, AgentResult, config, policy) |
| `core/security.py` | Sanitização, anti-traversal, allowlist de comandos |
| `core/agent_manager` | Registro, descoberta, habilitar/desabilitar |
| `core/execution_engine` | Timeout, isolamento de erros, duração |
| `core/orchestrator` | Ordem coleta → triagem → auditoria; paralelismo de coletores |
| `core/policy_engine` | Gate determinístico e exceções formais |
| `core/evidence_manager` | Evidências com SHA-256 e manifesto |
| `core/reporting_engine` | JSON, Markdown e SARIF 2.1.0 |
| `agents/security`, `agents/observability` | Agentes especializados |
| `integrations/*` | Adaptadores e parsers de ferramentas/APIs |
| `skills/*` | Capacidades reutilizáveis documentadas |
| `workflows/`, `.github/workflows/` | CI/CD reutilizável e pipeline por targets |

## Contratos dos agentes

Todo agente implementa `core.base.BaseAgent`: metadados declarativos
(`AgentMetadata`) + `execute(context) -> AgentResult`. Cada agente tem
`agent.md` com os 14 itens do contrato (identificação, objetivo,
responsabilidades, limites, entradas, saídas, ferramentas, dependências,
regras, critérios de execução/conclusão, erros, evidências, testes).

## Comunicação

Agentes se comunicam pelo `ExecutionContext` compartilhado: coletores
publicam `Finding`s; triagem classifica; remediação recomenda; auditoria
aplica a policy; reporting consolida. Coletores paralelos usam contextos
filhos e consolidação posterior (sem corrida de dados).

```mermaid
sequenceDiagram
    participant O as Orchestrator
    participant C as Coletores
    participant T as Triage
    participant P as Policy Engine
    participant E as Evidence/Reporting
    O->>C: executar (paralelo opcional)
    C-->>O: Finding[] normalizados
    O->>T: classificar e deduplicar
    T-->>O: Finding[] classificados
    O->>P: avaliar gate
    P-->>O: GateDecision
    O->>E: persistir evidências e relatórios
```

## Fluxo de execução

1. Configuração YAML é validada (Pydantic); segredos só via ambiente.
2. Orchestrator executa coletores, depois triagem/auditoria/reporting.
3. Policy Engine decide o gate; CLI devolve exit code 2 se bloqueado.
4. Evidence Manager grava resultados/decisão com hash; Reporting gera
   JSON/Markdown/SARIF.

## Integrações

Adaptadores em `integrations/<ferramenta>/adapter.py` com parsers reais
dos formatos JSON/XML das ferramentas e clientes HTTP com timeout,
limite de resposta e token via ambiente. Ferramenta ausente ou
integração desabilitada → `ToolUnavailable` → agente `SKIPPED`/`PARTIAL`.

## Modelagem de dados

- `Finding`: título, severidade, agente/ferramenta/regra, CWE/CVE/CVSS,
  localização, evidência sanitizada, classificação, justificativa,
  fingerprint SHA-256 (deduplicação).
- `AgentResult`: status, achados, métricas, recomendações, duração, erro.
- `GateDecision`: aprovado/bloqueado, motivos, contagens.
- `ExceptionRecord`: risco aceito com aprovador, referência e validade.

## Segurança

- Allowlist de binários, `subprocess` sem shell, ambiente mínimo, timeout.
- Sanitização de segredos/PII em logs, evidências e relatórios.
- Anti path-traversal em caminhos de entrada e saída.
- API com token obrigatório (503 sem token configurado), comparação em
  tempo constante e raiz permitida para alvos.
- DAST bloqueado sem `authorized_targets`; scan ativo é opt-in.

## Observabilidade

Logs JSON estruturados e sanitizados (`core/logging_utils.py`). O módulo
audita a observabilidade do projeto-alvo (Prometheus, Loki, Jaeger,
Alertmanager, Grafana, OpenTelemetry) sem exigir stack própria.

## Tratamento de falhas

`ToolUnavailable` → `SKIPPED`; `IntegrationError` → `PARTIAL` com erro
sanitizado; exceção inesperada → `FAILED` isolado pelo Execution Engine;
timeout obrigatório em comandos, HTTP e agentes.

## Extensibilidade

Novo agente: classe `BaseAgent` + `agent.md` + registro em
`core/agent_manager/registry.py` + testes. Nova ferramenta: adaptador em
`integrations/` com parser testado por fixture. Novo provedor de CI:
`providers/<provedor>/` reutilizando a CLI.
