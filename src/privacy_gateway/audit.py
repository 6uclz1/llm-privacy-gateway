from __future__ import annotations

import asyncio
import json
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


@dataclass(frozen=True, slots=True)
class AuditEvent:
    request_id: str
    provider: str
    endpoint: str
    mode: str
    decision: str
    counts: dict[str, int]
    text_characters: int
    elapsed_ms: int

    def payload(self) -> dict[str, Any]:
        return {"timestamp": datetime.now(UTC).isoformat(), **asdict(self)}


class AuditLogger:
    """Metadata-only JSONL audit log. Prompt bodies and detected values are never stored."""

    def __init__(self, path: Path | None) -> None:
        self._path = path
        self._lock = asyncio.Lock()

    async def write(self, event: AuditEvent) -> None:
        if self._path is None:
            return
        line = json.dumps(event.payload(), ensure_ascii=False, separators=(",", ":")) + "\n"
        async with self._lock:
            await asyncio.to_thread(self._append, line)

    def _append(self, line: str) -> None:
        assert self._path is not None
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with self._path.open("a", encoding="utf-8") as handle:
            handle.write(line)
