from privacy_gateway.models import PrivacyMode, Span
from privacy_gateway.policy import Policy


def test_deny_mode_blocks_any_finding():
    policy = Policy(mode=PrivacyMode.DENY, pseudonym_key="test")
    text = "mail alice@example.com"
    span = Span("private_email", 5, len(text), "alice@example.com")
    transformed, denied, redacted = policy.apply(text, (span,))
    assert transformed == text
    assert denied is True
    assert redacted is False


def test_redact_mode_uses_stable_non_secret_placeholder():
    policy = Policy(mode=PrivacyMode.REDACT, pseudonym_key="test")
    text = "mail alice@example.com twice alice@example.com"
    spans = (
        Span("private_email", 5, 22, "alice@example.com"),
        Span("private_email", 29, 46, "alice@example.com"),
    )
    transformed, denied, redacted = policy.apply(text, spans)
    assert denied is False
    assert redacted is True
    assert "alice@example.com" not in transformed
    assert transformed.count("[PRIVATE_EMAIL_") == 2
    placeholders = transformed.split("[PRIVATE_EMAIL_")
    assert placeholders[1][:8] == placeholders[2][:8]


def test_redact_mode_still_denies_secrets():
    policy = Policy(mode=PrivacyMode.REDACT, pseudonym_key="test")
    span = Span("secret", 0, 20, "sk-abcdefghijklmnopq")
    _, denied, redacted = policy.apply(span.text, (span,))
    assert denied is True
    assert redacted is False
