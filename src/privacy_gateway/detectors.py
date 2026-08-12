from __future__ import annotations

import asyncio
import re
import threading
from collections.abc import Sequence
from typing import Protocol

import httpx

from .models import Detection, Span


class Detector(Protocol):
    async def detect(self, text: str) -> Detection: ...

    async def detect_many(self, texts: Sequence[str]) -> tuple[Detection, ...]: ...

    async def warmup(self) -> None: ...

    async def aclose(self) -> None: ...


class DetectorUnavailable(RuntimeError):
    """Raised when the configured inference service cannot safely answer."""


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

    async def detect_many(self, texts: Sequence[str]) -> tuple[Detection, ...]:
        return tuple([await self.detect(text) for text in texts])

    async def warmup(self) -> None:
        await asyncio.to_thread(self._warmup_sync)

    def _warmup_sync(self) -> None:
        with self._lock:
            self._load()

    async def aclose(self) -> None:
        return None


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

    async def detect_many(self, texts: Sequence[str]) -> tuple[Detection, ...]:
        return tuple([await self.detect(text) for text in texts])

    async def warmup(self) -> None:
        return None

    async def aclose(self) -> None:
        return None


class RemoteDetector:
    """Client for the private inference microservice."""

    def __init__(
        self,
        base_url: str,
        *,
        token: str,
        timeout_seconds: float = 120.0,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._token = token
        self._client = client or httpx.AsyncClient(
            timeout=httpx.Timeout(timeout_seconds), follow_redirects=False
        )
        self._owns_client = client is None

    @property
    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self._token}"}

    async def detect(self, text: str) -> Detection:
        return (await self.detect_many([text]))[0]

    async def detect_many(self, texts: Sequence[str]) -> tuple[Detection, ...]:
        if not texts:
            return ()
        try:
            response = await self._client.post(
                f"{self._base_url}/v1/detect",
                headers=self._headers,
                json={"texts": list(texts)},
            )
            response.raise_for_status()
            payload = response.json()
            results = payload["results"]
            if len(results) != len(texts):
                raise ValueError("Inference result count does not match input count")
            return tuple(
                Detection(
                    text=text,
                    spans=tuple(
                        Span(
                            label=str(span["label"]),
                            start=int(span["start"]),
                            end=int(span["end"]),
                            text=str(span["text"]),
                            score=(float(span["score"]) if span.get("score") is not None else None),
                        )
                        for span in result["spans"]
                    ),
                )
                for text, result in zip(texts, results, strict=True)
            )
        except (httpx.HTTPError, KeyError, TypeError, ValueError) as exc:
            raise DetectorUnavailable("Privacy inference service is unavailable") from exc

    async def warmup(self) -> None:
        try:
            response = await self._client.get(f"{self._base_url}/ready", headers=self._headers)
            response.raise_for_status()
        except httpx.HTTPError as exc:
            raise DetectorUnavailable("Privacy inference service is not ready") from exc

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()


def build_detector(
    backend: str,
    *,
    checkpoint: str | None,
    device: str,
    inference_url: str | None = None,
    inference_token: str | None = None,
    inference_timeout_seconds: float = 120.0,
) -> Detector:
    if inference_url:
        if not inference_token:
            raise ValueError("An inference token is required for remote inference")
        return RemoteDetector(
            inference_url,
            token=inference_token,
            timeout_seconds=inference_timeout_seconds,
        )
    if backend == "opf":
        return OPFDetector(checkpoint=checkpoint, device=device)
    if backend == "regex":
        return RegexDetector()
    raise ValueError(f"Unknown detector backend: {backend}")
