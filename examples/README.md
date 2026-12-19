# Exemplos

- `config.example.yaml` — configuração completa comentada (integrações
  externas desabilitadas por padrão; endpoints locais de exemplo).
- `target-app/` — projeto-alvo **sintético** com vulnerabilidades
  fictícias e locais, apenas para demonstrar os agentes. Não é código
  de produção e não contém segredos reais.

Experimente:

```bash
devsecops-agents run security --target examples/target-app --output reports/exemplo
devsecops-agents run pipeline --config examples/config.example.yaml --target .
```
