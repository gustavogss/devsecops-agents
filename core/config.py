"""Carregamento e validação da configuração YAML."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from core.models import AppConfig, PolicyConfig


class ConfigError(Exception):
    """Configuração inválida ou ilegível."""


def load_config(path: Path | None = None) -> AppConfig:
    """Carrega a configuração de um YAML validado; sem arquivo, usa padrões."""
    if path is None:
        return AppConfig()
    if not path.is_file():
        raise ConfigError(f"Arquivo de configuração não encontrado: {path}")
    try:
        raw: Any = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        raise ConfigError(f"YAML inválido em {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError("A configuração deve ser um mapeamento YAML")
    try:
        return AppConfig.model_validate(raw)
    except ValidationError as exc:
        raise ConfigError(f"Configuração inválida: {exc}") from exc


def load_policy(path: Path) -> PolicyConfig:
    """Carrega uma policy YAML validada (policies/*.yaml)."""
    if not path.is_file():
        raise ConfigError(f"Policy não encontrada: {path}")
    raw: Any = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if isinstance(raw, dict) and "policy" in raw:
        raw = raw["policy"]
    try:
        return PolicyConfig.model_validate(raw)
    except ValidationError as exc:
        raise ConfigError(f"Policy inválida: {exc}") from exc


def resolve_token(token_env: str | None) -> str | None:
    """Resolve um token pelo NOME da variável de ambiente (nunca do YAML)."""
    if not token_env:
        return None
    value = os.environ.get(token_env)
    return value or None
