from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from typing import Any

import httpx
import uvicorn

from .config_templates import claude_hooks_config, claude_shell_config, codex_config
from .models import PrivacyMode
from .settings import DeploymentMode, InferenceSettings, Settings


def _extract_hook_texts(payload: dict[str, Any]) -> list[str]:
    event = payload.get("hook_event_name")
    if event == "UserPromptSubmit" and isinstance(payload.get("prompt"), str):
        return [payload["prompt"]]
    if event == "PostToolUse":
        response = payload.get("tool_response")
        if isinstance(response, str):
            return [response]
        if response is not None:
            return [json.dumps(response, ensure_ascii=False)]
    return []


def hook_claude(base_url: str) -> int:
    try:
        payload = json.load(sys.stdin)
    except (json.JSONDecodeError, OSError):
        print("Privacy hook received invalid JSON", file=sys.stderr)
        return 2
    token = os.environ.get("PRIVACY_GATEWAY_TOKEN")
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    try:
        with httpx.Client(timeout=25) as client:
            for text in _extract_hook_texts(payload):
                response = client.post(
                    f"{base_url.rstrip('/')}/scan",
                    headers=headers,
                    json={"text": text, "mode": PrivacyMode.DENY.value},
                )
                response.raise_for_status()
                result = response.json()
                if not result.get("allowed", False):
                    print(
                        json.dumps(
                            {
                                "decision": "block",
                                "reason": "Local privacy policy detected sensitive data",
                            }
                        )
                    )
                    return 0
    except (httpx.HTTPError, ValueError) as exc:
        print(f"Privacy gateway unavailable; failing closed: {exc}", file=sys.stderr)
        return 2
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="privacy-gateway")
    subparsers = parser.add_subparsers(dest="command", required=True)

    serve = subparsers.add_parser("serve", help="Start the loopback gateway")
    serve.add_argument("--host", default=None)
    serve.add_argument("--port", type=int, default=None)

    serve_api = subparsers.add_parser(
        "serve-api", help="Start the private server API behind Cloudflare Tunnel"
    )
    serve_api.add_argument("--host", default="0.0.0.0")
    serve_api.add_argument("--port", type=int, default=8080)

    serve_inference = subparsers.add_parser(
        "serve-inference", help="Start the private Privacy Filter inference service"
    )
    serve_inference.add_argument("--host", default="0.0.0.0")
    serve_inference.add_argument("--port", type=int, default=8081)

    subparsers.add_parser("download-model", help="Download and validate the OPF checkpoint")

    config = subparsers.add_parser("config", help="Print client configuration")
    config.add_argument("target", choices=["codex", "claude", "claude-hooks"])
    config.add_argument("--base-url", default="http://127.0.0.1:8787")

    hook = subparsers.add_parser("hook-claude", help="Run as a Claude Code command hook")
    hook.add_argument("--base-url", default="http://127.0.0.1:8787")
    return parser


def main() -> None:
    args = build_parser().parse_args()
    if args.command == "serve":
        defaults = Settings(deployment_mode=DeploymentMode.LOCAL)
        settings = Settings(
            deployment_mode=DeploymentMode.LOCAL,
            host=args.host or defaults.host,
            port=args.port or defaults.port,
        )
        from .app import create_app

        uvicorn.run(
            create_app(settings),
            host=settings.host,
            port=settings.port,
        )
        return
    if args.command == "serve-api":
        settings = Settings(
            deployment_mode=DeploymentMode.SERVER,
            host=args.host,
            port=args.port,
        )
        from .app import create_app

        uvicorn.run(create_app(settings), host=settings.host, port=settings.port)
        return
    if args.command == "serve-inference":
        settings = InferenceSettings(host=args.host, port=args.port)
        from .inference_app import create_inference_app

        uvicorn.run(create_inference_app(settings), host=settings.host, port=settings.port)
        return
    if args.command == "download-model":
        from .detectors import build_detector

        settings = InferenceSettings()
        detector = build_detector(
            settings.backend,
            checkpoint=settings.checkpoint,
            device=settings.device,
        )

        async def download() -> None:
            try:
                await detector.warmup()
            finally:
                await detector.aclose()

        asyncio.run(download())
        return
    if args.command == "config":
        if args.target == "codex":
            print(codex_config(args.base_url), end="")
        elif args.target == "claude":
            print(claude_shell_config(args.base_url), end="")
        else:
            print(claude_hooks_config(args.base_url), end="")
        return
    if args.command == "hook-claude":
        raise SystemExit(hook_claude(args.base_url))


if __name__ == "__main__":
    main()
