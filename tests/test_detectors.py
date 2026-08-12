import sys
from types import SimpleNamespace

import pytest

from privacy_gateway.detectors import OPFDetector


@pytest.mark.asyncio
async def test_opf_adapter_uses_structured_official_result(monkeypatch):
    detected_span = SimpleNamespace(
        label="private_person",
        start=0,
        end=5,
        text="Alice",
    )
    result = SimpleNamespace(detected_spans=(detected_span,))

    class FakeOPF:
        def __init__(self, **kwargs):
            assert kwargs["decode_mode"] == "viterbi"
            assert kwargs["output_mode"] == "typed"

        def redact(self, text):
            assert text == "Alice"
            return result

    monkeypatch.setitem(sys.modules, "opf", SimpleNamespace(OPF=FakeOPF))
    detection = await OPFDetector(device="cpu").detect("Alice")
    assert detection.spans[0].label == "private_person"
    assert detection.spans[0].text == "Alice"
