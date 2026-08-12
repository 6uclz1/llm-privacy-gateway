import json

import httpx
import pytest

from privacy_gateway.app import create_app
from privacy_gateway.detectors import RegexDetector
from privacy_gateway.models import PrivacyMode
from privacy_gateway.settings import DeploymentMode, Settings


@pytest.mark.asyncio
async def test_openai_request_is_redacted_and_streamed(tmp_path):
    captured = {}

    def upstream(request: httpx.Request) -> httpx.Response:
        captured["body"] = json.loads(request.content)
        captured["authorization"] = request.headers.get("authorization")
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            content=b'data: {"type":"response.completed"}\n\n',
        )

    upstream_client = httpx.AsyncClient(transport=httpx.MockTransport(upstream))
    settings = Settings(
        mode=PrivacyMode.REDACT,
        backend="regex",
        pseudonym_key="test",
        allow_mode_override=True,
        audit_path=tmp_path / "audit.jsonl",
    )
    app = create_app(settings, RegexDetector(), upstream_client)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            response = await client.post(
                "/openai/v1/responses",
                headers={"Authorization": "Bearer upstream"},
                json={"model": "gpt-test", "input": "mail alice@example.com"},
            )
    await upstream_client.aclose()
    assert response.status_code == 200
    assert response.text.startswith("data:")
    assert "alice@example.com" not in captured["body"]["input"]
    assert captured["authorization"] == "Bearer upstream"
    assert response.headers["x-privacy-request-id"]
    audit_text = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
    assert '"decision":"redact"' in audit_text
    assert "alice@example.com" not in audit_text


@pytest.mark.asyncio
async def test_secret_is_denied_without_calling_upstream():
    called = False

    def upstream(request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200)

    upstream_client = httpx.AsyncClient(transport=httpx.MockTransport(upstream))
    settings = Settings(mode=PrivacyMode.REDACT, backend="regex", pseudonym_key="test")
    app = create_app(settings, RegexDetector(), upstream_client)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            response = await client.post(
                "/anthropic/v1/messages",
                json={
                    "model": "claude-test",
                    "messages": [{"role": "user", "content": "sk-1234567890abcdefghijkl"}],
                },
            )
    await upstream_client.aclose()
    assert response.status_code == 422
    assert response.json()["error"]["type"] == "privacy_policy_denied"
    assert called is False


@pytest.mark.asyncio
async def test_gateway_token_is_required_when_configured():
    upstream_client = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _: httpx.Response(200))
    )
    settings = Settings(gateway_token="local-token", backend="regex")
    app = create_app(settings, RegexDetector(), upstream_client)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            response = await client.post("/scan", json={"text": "hello"})
    await upstream_client.aclose()
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_server_mode_requires_edge_origin_token_and_hides_client_credentials():
    captured = {}

    def upstream(request: httpx.Request) -> httpx.Response:
        captured["headers"] = dict(request.headers)
        return httpx.Response(200, json={"ok": True})

    upstream_client = httpx.AsyncClient(transport=httpx.MockTransport(upstream))
    settings = Settings(
        deployment_mode=DeploymentMode.SERVER,
        host="0.0.0.0",
        origin_token="origin-secret",
        inference_url="http://inference:8081",
        inference_token="internal",
        openai_api_key="provider-secret",
        backend="regex",
    )
    app = create_app(settings, RegexDetector(), upstream_client)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://api"
        ) as client:
            denied = await client.post("/openai/v1/responses", json={"input": "hello"})
            allowed = await client.post(
                "/openai/v1/responses",
                headers={
                    "x-privacy-origin-token": "origin-secret",
                    "authorization": "Bearer edge-client-token",
                    "cf-access-client-secret": "access-secret",
                },
                json={"input": "hello"},
            )
    await upstream_client.aclose()

    assert denied.status_code == 401
    assert allowed.status_code == 200
    assert captured["headers"]["authorization"] == "Bearer provider-secret"
    assert "x-privacy-origin-token" not in captured["headers"]
    assert "cf-access-client-secret" not in captured["headers"]
