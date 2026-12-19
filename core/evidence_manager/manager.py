"""Evidence Manager: evidências com integridade (SHA-256) e rastreabilidade."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from core.models import AgentResult, ExceptionRecord, GateDecision
from core.security import safe_join, sanitize_text


class EvidenceManager:
    """Armazena relatórios originais/processados, decisões e exceções."""

    def __init__(self, root: Path):
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)
        self._manifest_path = self.root / "manifest.json"
        self._entries: list[dict[str, Any]] = []
        if self._manifest_path.is_file():
            try:
                data = json.loads(self._manifest_path.read_text(encoding="utf-8"))
                self._entries = data.get("entries", [])
            except (json.JSONDecodeError, OSError):
                self._entries = []

    def _save(self, relative: str, content: str, kind: str) -> Path:
        path = safe_join(self.root, relative)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
        self._entries.append(
            {
                "path": relative,
                "kind": kind,
                "sha256": digest,
                "recorded_at": datetime.now(UTC).isoformat(),
            }
        )
        self._write_manifest()
        return path

    def _write_manifest(self) -> None:
        self._manifest_path.write_text(
            json.dumps({"entries": self._entries}, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

    def save_raw_report(self, tool: str, content: str) -> Path:
        """Relatório original da ferramenta (sanitizado antes de gravar)."""
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S")
        return self._save(f"raw/{tool}-{stamp}.txt", sanitize_text(content, 200_000), "raw")

    def save_result(self, result: AgentResult) -> Path:
        return self._save(
            f"results/{result.agent_id}.json",
            result.model_dump_json(indent=2),
            "result",
        )

    def save_gate_decision(self, decision: GateDecision) -> Path:
        return self._save(
            "decisions/gate-decision.json", decision.model_dump_json(indent=2), "decision"
        )

    def save_exception(self, record: ExceptionRecord) -> Path:
        return self._save(
            f"exceptions/{record.finding_fingerprint}.json",
            record.model_dump_json(indent=2),
            "exception",
        )

    def history(self) -> list[dict[str, Any]]:
        return list(self._entries)

    def verify(self) -> list[str]:
        """Recalcula hashes; devolve caminhos adulterados ou ausentes."""
        problems: list[str] = []
        for entry in self._entries:
            path = self.root / entry["path"]
            if not path.is_file():
                problems.append(entry["path"])
                continue
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            if digest != entry["sha256"]:
                problems.append(entry["path"])
        return problems
