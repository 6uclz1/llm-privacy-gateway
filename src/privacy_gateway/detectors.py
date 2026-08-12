from __future__ import annotations

import asyncio
import re
import threading
from collections.abc import Sequence
from typing import Protocol

from .models import Detection, Span


class Detector(Protocol):
    async def detect(self, text: str) -> Detection: ...


class OPFDetector:
    """Adapter around OpenAI's official ``opf.OPF`` Python API."""

    def __init__(self, *, checkpoint: str | None = None, device: str = "cpu") -> None:
        self._checkpoint = checkpoint
        self._device = device
        self._model = None
        self._lock = threading.Lock()

    def _load(self):
        if self._model is not None:
            return self._model
        try:
            from opf import OPF
        except ImportError as exc:
            raise RuntimeError(
                "OpenAI Privacy Filter is not installed. Run: uv sync --extra model"
            ) from exc
        self._model = OPF(
            model=self._checkpoint,
            device=self._device,
            output_mode="typed",
            decode_mode="viterbi",
            output_text_only=False,
        )
        return self._model

    def _detect_sync(self, text: str) -> Detection:
        with self._lock:
            result = self._load().redact(text)
        spans = tuple(
            Span(
                label=str(span.label).lower(),
                start=int(span.start),
                end=int(span.end),
                text=str(span.text),
            )
            for span in result.detected_spans
        )
        return Detection(text=text, spans=spans)

    async def detect(self, text: str) -> Detection:
        if not text:
            return Detection(text=text, spans=())
        return await asyncio.to_thread(self._detect_sync, text)


class RegexDetector:
    """Small deterministic detector for development and CI, not a model replacement."""

    _PATTERNS: Sequence[tuple[str, re.Pattern[str]]] = (
        (
            "private_email",
            re.compile(
                r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@"
                r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9.-])"
            ),
        ),
        (
            "private_phone",
            re.compile(
                r"(?<!\d)(?:\+81(?:[- ]?\d){9,10}|"
                r"0\d{1,4}-\d{1,4}-\d{3,4}|0[789]0\d{8})(?!\d)"
            ),
        ),
        (
            "secret",
            re.compile(
                r"(?<![A-Za-z0-9])(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|"
                r"AKIA[0-9A-Z]{16})(?![A-Za-z0-9])"
            ),
        ),
        (
            "account_number",
            re.compile(r"(?<!\d)(?:\d[ -]?){12,19}(?!\d)"),
        ),
        (
            "private_url",
            re.compile(
                r"https?://(?:localhost|127\.0\.0\.1|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)[^\s]+"
            ),
        ),
        (
            "private_address",
            re.compile(
                r"(?:〒\s*)?\d{3}-\d{4}\s*"
                r"[都道府県東京都大阪京都北海道\u4e00-\u9fff]{2,40}"
                r"[0-9\uff10-\uff19丁目番地号\-ー]+"
            ),
        ),
        (
            "private_date",
            re.compile(
                r"(?<!\d)(?:19|20)\d{2}[-/.年](?:0?[1-9]|1[0-2])[-/.月](?:0?[1-9]|[12]\d|3[01])日?(?!\d)"
            ),
        ),
    )

    async def detect(self, text: str) -> Detection:
        candidates: list[Span] = []
        for label, pattern in self._PATTERNS:
            for match in pattern.finditer(text):
                candidates.append(
                    Span(label=label, start=match.start(), end=match.end(), text=match.group())
                )
        # Prefer longer spans, then restore source order. This prevents nested matches.
        selected: list[Span] = []
        for span in sorted(candidates, key=lambda item: (-(item.end - item.start), item.start)):
            if not any(span.start < old.end and old.start < span.end for old in selected):
                selected.append(span)
        return Detection(text=text, spans=tuple(sorted(selected, key=lambda item: item.start)))


def build_detector(backend: str, *, checkpoint: str | None, device: str) -> Detector:
    if backend == "opf":
        return OPFDetector(checkpoint=checkpoint, device=device)
    if backend == "regex":
        return RegexDetector()
    raise ValueError(f"Unknown detector backend: {backend}")
