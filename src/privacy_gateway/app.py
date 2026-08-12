from __future__ import annotations

import json
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse, StreamingResponse

from .audit import AuditEvent, AuditLogger
from .detectors import Detector, build_detector
from .models import PrivacyMode, ScanRequest, ScanResponse, ScanSpan
from .policy import Policy
from .sanitize import sanitize_json
from .settings import Settings

HOP_BY_HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
}

RESPONSE_HEADERS = {
    "content-type",
    "cache-control",
    "request-id",
    "x-request-id",
    "openai-processing-ms",
    "anthropic-ratelimit-requests-limit",
    "anthropic-ratelimit-requests-remaining",
    "anthropic-ratelimit-tokens-limit",
    "anthropic-ratelimit-tokens-remaining",
    "retry-after",
}


def create_app(
    settings: Settings | None = None,
    detector: Detector | None = None,
    upstream_client: httpx.AsyncClient | None = None,
) -> FastAPI:
    settings = settings or Settings()
    detector = detector or build_detector(
        settings.backend, checkpoint=settings.checkpoint, device=settings.device
    )
    audit = AuditLogger(settings.audit_path)
    owns_client = upstream_client is None

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if upstream_client is None:
            app.state.client = httpx.AsyncClient(
                timeout=httpx.Timeout(settings.request_timeout_seconds),
                follow_redirects=False,
            )
        else:
            app.state.client = upstream_client
        yield
        if owns_client:
            await app.state.client.aclose()

    app = FastAPI(
        title="LLM Privacy Gateway",
        version="0.1.0",
        docs_url="/docs",
        redoc_url=None,
        lifespan=lifespan,
    )

    def authenticate(request: Request) -> None:
        expected = settings.gateway_token
        if expected is None:
            return
        authorization = request.headers.get("authorization", "")
        api_key = request.headers.get("x-api-key", "")
        if authorization != f"Bearer {expected}" and api_key != expected:
            raise HTTPException(status_code=401, detail="Invalid privacy gateway token")

    def resolve_mode(requested: str | None) -> PrivacyMode:
        if requested is None:
            return settings.mode
        if not settings.allow_mode_override:
            raise HTTPException(status_code=403, detail="Per-request mode override is disabled")
        try:
            return PrivacyMode(requested)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid x-privacy-mode") from exc

    def upstream_headers(request: Request, provider: str) -> dict[str, str]:
        headers = {
            key: value
            for key, value in request.headers.items()
            if key.lower() not in HOP_BY_HOP_HEADERS
            and key.lower() not in {"x-privacy-mode", "x-privacy-request-id"}
        }
        # Keep raw streaming byte handling simple and prevent compressed SSE from being
        # relayed without a matching Content-Encoding header.
        headers["accept-encoding"] = "identity"
        if provider == "openai" and settings.openai_api_key:
            headers["authorization"] = f"Bearer {settings.openai_api_key}"
        elif provider == "anthropic" and settings.anthropic_api_key:
            headers.pop("authorization", None)
            headers["x-api-key"] = settings.anthropic_api_key
        elif settings.gateway_token:
            raise HTTPException(
                status_code=503,
                detail=f"{provider.upper()} upstream credential is not configured",
            )
        return headers

    async def run_scan(text: str, mode: PrivacyMode) -> ScanResponse:
        detection = await detector.detect(text)
        policy = Policy(mode=mode, pseudonym_key=settings.pseudonym_key)
        transformed, denied, _ = policy.apply(text, detection.spans)
        return ScanResponse(
            allowed=not denied,
            mode=mode,
            redacted_text=transformed,
            spans=[
                ScanSpan(
                    label=span.label,
                    start=span.start,
                    end=span.end,
                    placeholder=policy.placeholder(span),
                )
                for span in detection.spans
            ],
            counts=detection.counts,
        )

    @app.get("/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "backend": settings.backend,
            "mode": settings.mode,
            "bind": settings.host,
        }

    @app.post("/scan", response_model=ScanResponse)
    async def scan(request: Request, payload: ScanRequest) -> ScanResponse:
        authenticate(request)
        # The authenticated local hook may deliberately ask for a stricter mode than
        # the proxy default. Header-based overrides on provider traffic remain gated.
        mode = payload.mode or settings.mode
        return await run_scan(payload.text, mode)

    @app.api_route(
        "/{provider}/v1/{path:path}",
        methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
    )
    async def proxy(
        provider: str,
        path: str,
        request: Request,
        x_privacy_mode: str | None = Header(default=None),
        x_privacy_request_id: str | None = Header(default=None),
    ):
        if provider not in {"openai", "anthropic"}:
            raise HTTPException(status_code=404, detail="Unknown provider")
        authenticate(request)
        mode = resolve_mode(x_privacy_mode)
        request_id = x_privacy_request_id or uuid.uuid4().hex
        started = time.perf_counter()
        content_length = request.headers.get("content-length")
        if content_length and content_length.isdigit():
            if int(content_length) > settings.max_request_bytes:
                raise HTTPException(status_code=413, detail="Request exceeds privacy scan limit")
        body = await request.body()
        if len(body) > settings.max_request_bytes:
            raise HTTPException(status_code=413, detail="Request exceeds privacy scan limit")

        sanitized_body = body
        counts: dict[str, int] = {}
        text_characters = 0
        decision = "forward"
        if body and request.method in {"POST", "PUT", "PATCH"}:
            try:
                payload = json.loads(body)
            except json.JSONDecodeError as exc:
                raise HTTPException(status_code=400, detail="Expected a JSON request body") from exc
            result = await sanitize_json(
                payload,
                detector,
                Policy(mode=mode, pseudonym_key=settings.pseudonym_key),
            )
            counts = result.counts
            text_characters = sum(item.original_length for item in result.findings)
            if result.denied:
                decision = "deny"
                await audit.write(
                    AuditEvent(
                        request_id=request_id,
                        provider=provider,
                        endpoint=f"/v1/{path}",
                        mode=mode.value,
                        decision=decision,
                        counts=counts,
                        text_characters=text_characters,
                        elapsed_ms=int((time.perf_counter() - started) * 1000),
                    )
                )
                return JSONResponse(
                    status_code=422,
                    content={
                        "error": {
                            "type": "privacy_policy_denied",
                            "message": "Request blocked by the local privacy policy",
                            "request_id": request_id,
                            "counts": counts,
                        }
                    },
                    headers={"x-privacy-request-id": request_id},
                )
            if result.redacted:
                decision = "redact"
                sanitized_body = json.dumps(
                    result.value, ensure_ascii=False, separators=(",", ":")
                ).encode()

        base_url = (
            settings.openai_base_url if provider == "openai" else settings.anthropic_base_url
        ).rstrip("/")
        url = f"{base_url}/v1/{path}"
        if request.url.query:
            url = f"{url}?{request.url.query}"
        upstream_request = request.app.state.client.build_request(
            request.method,
            url,
            headers=upstream_headers(request, provider),
            content=sanitized_body,
        )
        try:
            upstream = await request.app.state.client.send(upstream_request, stream=True)
        except httpx.HTTPError as exc:
            raise HTTPException(status_code=502, detail="Upstream provider is unavailable") from exc

        await audit.write(
            AuditEvent(
                request_id=request_id,
                provider=provider,
                endpoint=f"/v1/{path}",
                mode=mode.value,
                decision=decision,
                counts=counts,
                text_characters=text_characters,
                elapsed_ms=int((time.perf_counter() - started) * 1000),
            )
        )

        async def stream() -> AsyncIterator[bytes]:
            try:
                # Mock transports and a few custom httpx transports may eagerly consume
                # the response. Real provider responses stay on the raw streaming path.
                if upstream.is_stream_consumed:
                    yield upstream.content
                else:
                    async for chunk in upstream.aiter_raw():
                        yield chunk
            finally:
                await upstream.aclose()

        response_headers = {
            key: value for key, value in upstream.headers.items() if key.lower() in RESPONSE_HEADERS
        }
        response_headers["x-privacy-request-id"] = request_id
        return StreamingResponse(
            stream(),
            status_code=upstream.status_code,
            headers=response_headers,
            media_type=None,
        )

    return app


app = create_app()
