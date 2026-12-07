"""State lives on disk; prompts get a short rendered view of it."""
from __future__ import annotations

import json
from pathlib import Path

from pydantic import BaseModel


class Finding(BaseModel):
    id: str
    vuln_class: str
    file: str
    line: int
    summary: str
    poc: str | None = None
    oracle_confirmed: bool = False


class Memory:
    def __init__(self, run_dir: Path):
        self.dir = Path(run_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.notes_path = self.dir / "notes.md"
        self.findings_path = self.dir / "findings.json"

    def add_note(self, text: str) -> None:
        with self.notes_path.open("a", encoding="utf-8") as f:
            f.write(f"- {text}\n")

    def findings(self) -> list[Finding]:
        if not self.findings_path.exists():
            return []
        return [Finding(**d) for d in json.loads(self.findings_path.read_text("utf-8"))]

    def save_finding(self, finding: Finding) -> None:
        items = [f for f in self.findings() if f.id != finding.id] + [finding]
        self.findings_path.write_text(
            json.dumps([f.model_dump() for f in items], indent=2), encoding="utf-8"
        )

    def render(self, max_chars: int = 3000) -> str:
        """Compact view for the prompt: the tail of the notes, kept small for 8-16K ctx."""
        if not self.notes_path.exists():
            return ""
        return self.notes_path.read_text("utf-8")[-max_chars:]
