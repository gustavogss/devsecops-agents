# Especificação de relatórios e evidências

## Formatos

JSON (completo), Markdown (leitura humana) e SARIF 2.1.0 (GitHub Code
Scanning). Resumo com contagens por severidade/classificação/status e
decisão do gate.

## Evidências

Evidence Manager grava resultados, decisão e exceções com manifesto
SHA-256 verificável (`verify()` detecta adulteração/ausência).
Relatórios originais de ferramentas são sanitizados antes de gravar.
