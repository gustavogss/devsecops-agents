"""Fixtures compartilhadas."""

from __future__ import annotations

from pathlib import Path

import pytest

from core.models import (
    AppConfig,
    Classification,
    ExecutionContext,
    Finding,
    Severity,
)


@pytest.fixture
def config() -> AppConfig:
    return AppConfig()


@pytest.fixture
def context(tmp_path: Path, config: AppConfig) -> ExecutionContext:
    return ExecutionContext(
        target_path=tmp_path,
        config=config,
        output_dir=tmp_path / "reports",
    )


@pytest.fixture
def make_finding():
    def _make(**kwargs) -> Finding:
        defaults = {
            "title": "Achado de teste",
            "severity": Severity.HIGH,
            "agent": "sast",
            "tool": "semgrep",
            "rule_id": "regra-teste",
            "file_path": "app.py",
            "line_start": 10,
            "evidence": "evidência técnica",
            "classification": Classification.NEEDS_REVIEW,
        }
        defaults.update(kwargs)
        return Finding(**defaults)

    return _make
