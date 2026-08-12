from __future__ import annotations

from typing import Any

from .detectors import Detector
from .models import SanitizeResult, TextFinding
from .policy import Policy

STRUCTURAL_STRING_KEYS = {
    "type",
    "role",
    "model",
    "id",
    "call_id",
    "item_id",
    "tool_call_id",
    "status",
    "object",
    "finish_reason",
}


async def sanitize_json(value: Any, detector: Detector, policy: Policy) -> SanitizeResult:
    findings: list[TextFinding] = []
    denied = False
    redacted = False

    candidates: list[str] = []

    def collect(current: Any, key: str | None = None) -> None:
        if isinstance(current, dict):
            for item_key, item in current.items():
                collect(item, item_key)
        elif isinstance(current, list):
            for item in current:
                collect(item)
        elif isinstance(current, str) and key not in STRUCTURAL_STRING_KEYS and current.strip():
            candidates.append(current)

    collect(value)
    detections = iter(await detector.detect_many(candidates))

    async def walk(current: Any, path: str, key: str | None = None) -> Any:
        nonlocal denied, redacted
        if isinstance(current, dict):
            return {
                item_key: await walk(item, f"{path}.{item_key}", item_key)
                for item_key, item in current.items()
            }
        if isinstance(current, list):
            return [await walk(item, f"{path}[{index}]") for index, item in enumerate(current)]
        if isinstance(current, str) and key not in STRUCTURAL_STRING_KEYS and current.strip():
            detection = next(detections)
            if not detection.spans:
                return current
            findings.append(
                TextFinding(path=path, original_length=len(current), spans=detection.spans)
            )
            transformed, text_denied, text_redacted = policy.apply(current, detection.spans)
            denied = denied or text_denied
            redacted = redacted or text_redacted
            return transformed
        return current

    transformed = await walk(value, "$")
    # Never forward a partially redacted body when another field caused a denial.
    if denied:
        transformed = value
        redacted = False
    return SanitizeResult(
        value=transformed,
        findings=tuple(findings),
        denied=denied,
        redacted=redacted,
    )
