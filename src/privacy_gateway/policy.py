from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass, field

from .models import Action, PrivacyMode, Span

DEFAULT_ACTIONS: dict[str, Action] = {
    "secret": Action.DENY,
    "account_number": Action.DENY,
    "private_email": Action.REDACT,
    "private_phone": Action.REDACT,
    "private_address": Action.REDACT,
    "private_person": Action.REDACT,
    "private_date": Action.AUDIT,
    "private_url": Action.AUDIT,
}


@dataclass(slots=True)
class Policy:
    mode: PrivacyMode
    pseudonym_key: str
    actions: dict[str, Action] = field(default_factory=lambda: dict(DEFAULT_ACTIONS))

    def action_for(self, label: str) -> Action:
        if self.mode == PrivacyMode.AUDIT:
            return Action.AUDIT
        if self.mode == PrivacyMode.DENY:
            return Action.DENY
        return self.actions.get(label, Action.REDACT)

    def placeholder(self, span: Span) -> str:
        digest = (
            hmac.new(
                self.pseudonym_key.encode(),
                f"{span.label}\0{span.text}".encode(),
                hashlib.sha256,
            )
            .hexdigest()[:8]
            .upper()
        )
        return f"[{span.label.upper()}_{digest}]"

    def apply(self, text: str, spans: tuple[Span, ...]) -> tuple[str, bool, bool]:
        denied = any(self.action_for(span.label) == Action.DENY for span in spans)
        if denied or not spans:
            return text, denied, False

        redactable = [span for span in spans if self.action_for(span.label) == Action.REDACT]
        if not redactable:
            return text, False, False
        result = text
        for span in reversed(redactable):
            result = result[: span.start] + self.placeholder(span) + result[span.end :]
        return result, False, result != text
