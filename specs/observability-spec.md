# Especificação de observabilidade

## Fontes

Prometheus (métricas), Loki (logs), Jaeger/OpenTelemetry (traces),
Alertmanager (alertas), Grafana (dashboards), health checks HTTP.

## Limiares padrão

Latência p95 1s, taxa de erros 5%, CPU/memória 85% — configuráveis em
`observability` no YAML. Endpoint ausente → agente `SKIPPED`.

## Correlação

Incidente provável somente com sinais altos/críticos de ≥2 fontes
(métricas, logs, traces, disponibilidade, alertas, performance).
