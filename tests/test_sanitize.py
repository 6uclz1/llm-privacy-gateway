import pytest

from privacy_gateway.detectors import RegexDetector
from privacy_gateway.models import PrivacyMode
from privacy_gateway.policy import Policy
from privacy_gateway.sanitize import sanitize_json


@pytest.mark.asyncio
async def test_sanitizes_nested_openai_and_anthropic_text_fields():
    body = {
        "model": "gpt-test",
        "input": [
            {"role": "user", "content": "連絡先 alice@example.com"},
            {"type": "function_call_output", "output": "電話 090-1234-5678"},
        ],
    }
    result = await sanitize_json(
        body,
        RegexDetector(),
        Policy(mode=PrivacyMode.REDACT, pseudonym_key="test"),
    )
    assert result.denied is False
    assert result.redacted is True
    assert result.value["model"] == "gpt-test"
    assert "alice@example.com" not in result.value["input"][0]["content"]
    assert "090-1234-5678" not in result.value["input"][1]["output"]
    assert result.counts == {"private_email": 1, "private_phone": 1}


@pytest.mark.asyncio
async def test_denial_returns_original_body_without_partial_redaction():
    secret = "sk-1234567890abcdefghijkl"
    body = {"input": "alice@example.com", "secret": secret}
    result = await sanitize_json(
        body,
        RegexDetector(),
        Policy(mode=PrivacyMode.REDACT, pseudonym_key="test"),
    )
    assert result.denied is True
    assert result.redacted is False
    assert result.value == body


@pytest.mark.asyncio
async def test_email_next_to_japanese_text_is_detected():
    result = await sanitize_json(
        {"input": "連絡先はalice@example.comです"},
        RegexDetector(),
        Policy(mode=PrivacyMode.REDACT, pseudonym_key="test"),
    )
    assert result.counts == {"private_email": 1}
    assert "alice@example.com" not in result.value["input"]
