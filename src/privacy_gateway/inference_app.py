from __future__ import annotations

import secrets
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request

from .detectors import Detector, build_detector
from .models import DetectedSpan, DetectRequest, DetectResponse, DetectResult
from .settings import InferenceSettings


def create_inference_app(
    settings: InferenceSettings | None = None,
    detector: Detector | None = None,
) -> FastAPI:
    settings = settings or InferenceSettings()
    detector = detector or build_detector(
        settings.backend,
        checkpoint=settings.checkpoint,
        device=settings.device,
    )

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        if settings.preload:
            await detector.warmup()
        yield
        await detector.aclose()

    app = FastAPI(
        title="LLM Privacy Inference",
        version="0.2.0",
        docs_url=None,
        redoc_url=None,
        lifespan=lifespan,
    )

    def authenticate(request: Request) -> None:
        authorization = request.headers.get("authorization", "")
        expected = f"Bearer {settings.service_token}"
        if not secrets.compare_digest(authorization.encode(), expected.encode()):
            raise HTTPException(status_code=401, detail="Invalid inference service token")

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "service": "inference"}

    @app.get("/ready")
    async def ready(request: Request) -> dict[str, str]:
        authenticate(request)
        await detector.warmup()
        return {"status": "ready", "backend": settings.backend}

    @app.post("/v1/detect", response_model=DetectResponse)
    async def detect(request: Request, payload: DetectRequest) -> DetectResponse:
        authenticate(request)
        if len(payload.texts) > settings.max_batch_size:
            raise HTTPException(status_code=413, detail="Inference batch is too large")
        if sum(len(text) for text in payload.texts) > settings.max_text_characters:
            raise HTTPException(status_code=413, detail="Inference text is too large")
        detections = await detector.detect_many(payload.texts)
        return DetectResponse(
            results=[
                DetectResult(
                    spans=[
                        DetectedSpan(
                            label=span.label,
                            start=span.start,
                            end=span.end,
                            text=span.text,
                            score=span.score,
                        )
                        for span in detection.spans
                    ]
                )
                for detection in detections
            ]
        )

    return app
