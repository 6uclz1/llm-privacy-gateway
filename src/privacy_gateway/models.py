from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class PrivacyMode(StrEnum):
    AUDIT = "audit"
    DENY = "deny"
    REDACT = "redact"


class Action(StrEnum):
    AUDIT = "audit"
    DENY = "deny"
    REDACT = "redact"


@dataclass(frozen=True, slots=True)
class Span:
    label: str
    start: int
    end: int
    text: str
    score: float | None = None


@dataclass(frozen=True, slots=True)
class Detection:
    text: str
    spans: tuple[Span, ...]

    @property
    def counts(self) -> dict[str, int]:
        return dict(Counter(span.label for span in self.spans))


@dataclass(frozen=True, slots=True)
class TextFinding:
    path: str
    original_length: int
    spans: tuple[Span, ...]


@dataclass(frozen=True, slots=True)
class SanitizeResult:
    value: Any
    findings: tuple[TextFinding, ...]
    denied: bool
    redacted: bool

    @property
    def counts(self) -> dict[str, int]:
        return dict(Counter(span.label for finding in self.findings for span in finding.spans))


class ScanRequest(BaseModel):
    text: str = Field(min_length=1)
    mode: PrivacyMode | None = None


class ScanSpan(BaseModel):
    label: str
    start: int
    end: int
    placeholder: str


class ScanResponse(BaseModel):
    allowed: bool
    mode: PrivacyMode
    redacted_text: str
    spans: list[ScanSpan]
    counts: dict[str, int]


class DetectRequest(BaseModel):
    texts: list[str] = Field(min_length=1)


class DetectedSpan(BaseModel):
    label: str
    start: int
    end: int
    text: str
    score: float | None = None


class DetectResult(BaseModel):
    spans: list[DetectedSpan]


class DetectResponse(BaseModel):
    results: list[DetectResult]
