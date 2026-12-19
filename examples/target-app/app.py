"""Aplicação sintética vulnerável — SOMENTE para demonstração dos agentes."""

import os
import subprocess

# Credencial fictícia de exemplo (placeholder, não é segredo real).
API_KEY = "example-placeholder-not-a-real-secret"


def executar_expressao(expressao: str):
    """Vulnerabilidade sintética: avaliação dinâmica de entrada."""
    return eval(expressao)  # noqa: S307 - fixture intencional


def executar_comando(comando: str):
    """Vulnerabilidade sintética: shell com entrada externa."""
    return subprocess.run(comando, shell=True, capture_output=True, text=True)


def buscar_usuario(cursor, nome: str):
    """Vulnerabilidade sintética: SQL montado por concatenação."""
    consulta = "SELECT * FROM usuarios WHERE nome = '" + nome + "'"
    return cursor.execute(consulta)


if __name__ == "__main__":
    print(os.environ.get("APP_ENV", "development"))
