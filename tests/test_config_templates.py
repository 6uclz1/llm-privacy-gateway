import json

from privacy_gateway.config_templates import claude_hooks_config, codex_config


def test_codex_config_uses_responses_api():
    rendered = codex_config()
    assert 'wire_api = "responses"' in rendered
    assert "/openai/v1" in rendered


def test_claude_hook_config_contains_both_boundaries():
    rendered = json.loads(claude_hooks_config())
    assert "UserPromptSubmit" in rendered["hooks"]
    assert "PostToolUse" in rendered["hooks"]
