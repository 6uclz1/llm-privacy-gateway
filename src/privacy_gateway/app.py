from __future__ import annotations

import json
import secrets
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse, StreamingResponse

from .audit import AuditEvent, AuditLogger
from .detectors import Detector, DetectorUnavailable, build_detector
from .models import PrivacyMode, ScanRequest, ScanResponse, ScanSpan
from .policy import Policy
from .sanitize import sanitize_json
from .settings import DeploymentMode, Settings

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
        settings.backend,
        checkpoint=settings.checkpoint,
        device=settings.device,
        inference_url=settings.inference_url,
        inference_token=settings.inference_token,
        inference_timeout_seconds=settings.inference_timeout_seconds,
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
        await detector.aclose()

    app = FastAPI(
        title="LLM Privacy Gateway",
        version="0.2.0",
        docs_url="/docs",
        redoc_url=None,
        lifespan=lifespan,
    )

    def authenticate(request: Request) -> None:
        if settings.deployment_mode == DeploymentMode.SERVER:
            presented = request.headers.get("x-privacy-origin-token", "")
            expected = settings.origin_token or ""
            if not secrets.compare_digest(presented.encode(), expected.encode()):
                raise HTTPException(status_code=401, detail="Invalid origin token")
            return
        expected = settings.gateway_token
        if expected is None:
            return
        authorization = request.headers.get("authorization", "")
        api_key = request.headers.get("x-api-key", "")
        if not (
            secrets.compare_digest(authorization.encode(), f"Bearer {expected}".encode())
            or secrets.compare_digest(api_key.encode(), expected.encode())
        ):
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
            and key.lower()
            not in {
                "x-privacy-mode",
                "x-privacy-request-id",
                "x-privacy-origin-token",
                "cf-access-client-id",
                "cf-access-client-secret",
                "cf-access-jwt-assertion",
                "cf-connecting-ip",
                "x-forwarded-for",
            }
        }
        # Keep raw streaming byte handling simple and prevent compressed SSE from being
        # relayed without a matching Content-Encoding header.
        headers["accept-encoding"] = "identity"
        if provider == "openai" and settings.openai_api_key:
            headers["authorization"] = f"Bearer {settings.openai_api_key}"
        elif provider == "anthropic" and settings.anthropic_api_key:
            headers.pop("authorization", None)
            headers["x-api-key"] = settings.anthropic_api_key
        elif settings.gateway_token or settings.deployment_mode == DeploymentMode.SERVER:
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
            "deployment": settings.deployment_mode,
            "inference": "remote" if settings.inference_url else "in-process",
        }

    @app.get("/ready")
    async def ready(request: Request) -> dict[str, str]:
        authenticate(request)
        try:
            await detector.warmup()
        except DetectorUnavailable as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        return {"status": "ready"}

    @app.post("/scan", response_model=ScanResponse)
    async def scan(request: Request, payload: ScanRequest) -> ScanResponse:
        authenticate(request)
        # The authenticated local hook may deliberately ask for a stricter mode than
        # the proxy default. Header-based overrides on provider traffic remain gated.
        mode = payload.mode or settings.mode
        try:
            return await run_scan(payload.text, mode)
        except DetectorUnavailable as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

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
        chunks: list[bytes] = []
        received = 0
        async for chunk in request.stream():
            received += len(chunk)
            if received > settings.max_request_bytes:
                raise HTTPException(status_code=413, detail="Request exceeds privacy scan limit")
            chunks.append(chunk)
        body = b"".join(chunks)

        sanitized_body = body
        counts: dict[str, int] = {}
        text_characters = 0
        decision = "forward"
        if body and request.method in {"POST", "PUT", "PATCH"}:
            try:
                payload = json.loads(body)
            except json.JSONDecodeError as exc:
                raise HTTPException(status_code=400, detail="Expected a JSON request body") from exc
            try:
                result = await sanitize_json(
                    payload,
                    detector,
                    Policy(mode=mode, pseudonym_key=settings.pseudonym_key),
                )
            except DetectorUnavailable as exc:
                raise HTTPException(status_code=503, detail=str(exc)) from exc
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
