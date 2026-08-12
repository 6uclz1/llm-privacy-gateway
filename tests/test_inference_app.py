import httpx
import pytest

from privacy_gateway.detectors import RegexDetector, RemoteDetector
from privacy_gateway.inference_app import create_inference_app
from privacy_gateway.settings import InferenceSettings


@pytest.mark.asyncio
async def test_inference_service_requires_service_token():
    settings = InferenceSettings(service_token="internal", backend="regex", preload=False)
    app = create_inference_app(settings, RegexDetector())
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://inference"
        ) as client:
            denied = await client.post("/v1/detect", json={"texts": ["alice@example.com"]})
            allowed = await client.post(
                "/v1/detect",
                headers={"Authorization": "Bearer internal"},
                json={"texts": ["alice@example.com", "public text"]},
            )

    assert denied.status_code == 401
    assert allowed.status_code == 200
    payload = allowed.json()
    assert payload["results"][0]["spans"][0]["label"] == "private_email"
    assert payload["results"][1]["spans"] == []


@pytest.mark.asyncio
async def test_remote_detector_uses_batched_private_api():
    captured = {}

    def inference(request: httpx.Request) -> httpx.Response:
        captured["authorization"] = request.headers.get("authorization")
        captured["payload"] = request.read().decode()
        return httpx.Response(
            200,
            json={
                "results": [
                    {
                        "spans": [
                            {
                                "label": "private_email",
                                "start": 0,
                                "end": 17,
                                "text": "alice@example.com",
                                "score": None,
                            }
                        ]
                    },
                    {"spans": []},
                ]
            },
        )

    client = httpx.AsyncClient(transport=httpx.MockTransport(inference))
    detector = RemoteDetector("http://inference:8081", token="internal", client=client)
    detections = await detector.detect_many(["alice@example.com", "public"])
    await client.aclose()

    assert captured["authorization"] == "Bearer internal"
    assert '"texts"' in captured["payload"]
    assert detections[0].spans[0].text == "alice@example.com"
    assert detections[1].spans == ()
