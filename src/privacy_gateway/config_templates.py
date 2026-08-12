from __future__ import annotations

import json


def codex_config(base_url: str = "http://127.0.0.1:8787") -> str:
    return f'''model_provider = "privacy_proxy"

[model_providers.privacy_proxy]
name = "Local Privacy Gateway"
base_url = "{base_url}/openai/v1"
wire_api = "responses"
env_key = "PRIVACY_GATEWAY_TOKEN"
'''


def claude_shell_config(base_url: str = "http://127.0.0.1:8787") -> str:
    return (
        f'export ANTHROPIC_BASE_URL="{base_url}/anthropic"\n'
        'export ANTHROPIC_AUTH_TOKEN="$PRIVACY_GATEWAY_TOKEN"\n'
    )


def claude_hooks_config(base_url: str = "http://127.0.0.1:8787") -> str:
    hook = {
        "type": "command",
        "command": f"privacy-gateway hook-claude --base-url {base_url}",
        "timeout": 30,
    }
    payload = {
        "hooks": {
            "UserPromptSubmit": [{"hooks": [hook]}],
            "PostToolUse": [{"matcher": "*", "hooks": [hook]}],
        }
    }
    return json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
