"""Lifecycle regression tests for the Hermes plugin registry and capabilities."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from hermes_plugin_src.capabilities.code_scan import CodeScanCapability
from hermes_plugin_src.capabilities.pii_scan import PiiScanCapability
from hermes_plugin_src.capabilities.prompt_scan import PromptScanCapability
from hermes_plugin_src.cli_runner import CliResult
from hermes_plugin_src.registry import register_capabilities

_INVALID_TIMEOUTS: list[Any] = [
    0,
    -1,
    -0.5,
    False,
    True,
    "10",
    None,
    float("nan"),
    float("inf"),
    float("-inf"),
]


class _RecordingHermesContext:
    def __init__(self) -> None:
        self.hooks: list[str] = []
        self.callbacks: dict[str, list[Callable[..., Any]]] = {}

    def register_hook(self, hook_name: str, callback: Callable[..., Any]) -> None:
        self.hooks.append(hook_name)
        self.callbacks.setdefault(hook_name, []).append(callback)


def _prompt_scan_result(verdict: str = "pass") -> CliResult:
    payload = {
        "schema_version": "1.0",
        "ok": verdict == "pass",
        "verdict": verdict,
        "risk_level": "low",
        "threat_type": "none",
        "findings": [],
    }
    return CliResult(stdout=json.dumps(payload), stderr="", exit_code=0)


def _pii_scan_result(verdict: str = "pass") -> CliResult:
    payload: dict[str, Any] = {"verdict": verdict, "findings": []}
    return CliResult(stdout=json.dumps(payload), stderr="", exit_code=0)


def _register_pii_post_llm_hook(
    monkeypatch: pytest.MonkeyPatch,
) -> Callable[..., Any]:
    monkeypatch.delenv("PII_CHECKER_HOOK_ENABLED", raising=False)
    monkeypatch.delenv("PII_CHECKER_MODE", raising=False)
    ctx = _RecordingHermesContext()
    config: dict[str, Any] = {
        "capabilities": {
            "pii-scan-user-input": {
                "enabled": True,
                "timeout": 10,
                "policy": "observe",
                "include_low_confidence": False,
            },
        },
    }
    register_capabilities(ctx, [PiiScanCapability()], config)
    return ctx.callbacks["post_llm_call"][0]


class TestPromptScanEnvOverride:
    @pytest.mark.parametrize(
        ("enabled_env", "configured_enabled", "expected_hooks"),
        [
            ("true", False, ["pre_llm_call"]),
            (" TRUE ", False, ["pre_llm_call"]),
            ("false", True, []),
            (" False ", True, []),
            ("maybe", False, []),
            ("maybe", True, ["pre_llm_call"]),
        ],
    )
    def test_prompt_scanner_hook_enabled_override(
        self,
        monkeypatch: pytest.MonkeyPatch,
        enabled_env: str,
        configured_enabled: bool,
        expected_hooks: list[str],
    ) -> None:
        monkeypatch.setenv("PROMPT_SCANNER_HOOK_ENABLED", enabled_env)
        ctx = _RecordingHermesContext()
        config: dict[str, Any] = {
            "capabilities": {
                "prompt-scan-user-input": {
                    "enabled": configured_enabled,
                    "timeout": 15,
                },
            },
        }

        register_capabilities(ctx, [PromptScanCapability()], config)

        assert ctx.hooks == expected_hooks


class TestMalformedConfigFailOpen:
    @pytest.mark.parametrize(
        "bad_config",
        [None, 123, ["capabilities"], "capabilities"],
    )
    def test_non_dict_config_fails_open(
        self,
        caplog: pytest.LogCaptureFixture,
        bad_config: Any,
    ) -> None:
        ctx = _RecordingHermesContext()

        with caplog.at_level("ERROR", logger="agent-sec-core"):
            register_capabilities(ctx, [PromptScanCapability()], bad_config)

        assert ctx.hooks == []
        assert "no capabilities registered" in caplog.text

    @pytest.mark.parametrize(
        "bad_caps",
        [
            None,
            42,
            ["prompt-scan-user-input"],
            "prompt-scan-user-input",
        ],
    )
    def test_non_dict_capabilities_section_fails_open(
        self,
        caplog: pytest.LogCaptureFixture,
        bad_caps: Any,
    ) -> None:
        ctx = _RecordingHermesContext()

        with caplog.at_level("ERROR", logger="agent-sec-core"):
            register_capabilities(
                ctx,
                [PromptScanCapability()],
                {"capabilities": bad_caps},
            )

        assert ctx.hooks == []
        assert "[capabilities]" in caplog.text

    @pytest.mark.parametrize("bad_entry", [None, True, ["enabled"], "enabled"])
    def test_non_dict_capability_entry_does_not_block_siblings(
        self,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
        bad_entry: Any,
    ) -> None:
        monkeypatch.delenv("CODE_SCANNER_HOOK_ENABLED", raising=False)
        ctx = _RecordingHermesContext()
        config: dict[str, Any] = {
            "capabilities": {
                "prompt-scan-user-input": bad_entry,
                "code-scan": {
                    "enabled": True,
                    "timeout": 10,
                    "enable_block": False,
                },
            },
        }
        code_cap = CodeScanCapability()

        with caplog.at_level("ERROR", logger="agent-sec-core"):
            register_capabilities(
                ctx,
                [PromptScanCapability(), code_cap],
                config,
            )

        assert ctx.hooks == ["pre_tool_call"]
        assert code_cap._timeout == 10.0
        assert "prompt-scan-user-input" in caplog.text


class TestTimeoutValidation:
    @pytest.mark.parametrize("bad_timeout", _INVALID_TIMEOUTS)
    def test_invalid_timeout_raises_value_error(
        self,
        bad_timeout: Any,
    ) -> None:
        ctx = _RecordingHermesContext()
        cap = PromptScanCapability()

        with pytest.raises(ValueError, match="finite positive number"):
            cap.register(ctx, {"enabled": True, "timeout": bad_timeout})

        assert ctx.hooks == []

    @pytest.mark.parametrize("bad_timeout", _INVALID_TIMEOUTS)
    def test_invalid_timeout_is_isolated_from_siblings(
        self,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
        bad_timeout: Any,
    ) -> None:
        monkeypatch.delenv("PROMPT_SCANNER_HOOK_ENABLED", raising=False)
        monkeypatch.delenv("CODE_SCANNER_HOOK_ENABLED", raising=False)
        ctx = _RecordingHermesContext()
        prompt_cap = PromptScanCapability()
        code_cap = CodeScanCapability()
        config: dict[str, Any] = {
            "capabilities": {
                "prompt-scan-user-input": {
                    "enabled": True,
                    "timeout": bad_timeout,
                },
                "code-scan": {
                    "enabled": True,
                    "timeout": 7,
                    "enable_block": False,
                },
            },
        }

        with caplog.at_level("ERROR", logger="agent-sec-core"):
            register_capabilities(ctx, [prompt_cap, code_cap], config)

        assert ctx.hooks == ["pre_tool_call"]
        assert type(code_cap._timeout) is float
        assert code_cap._timeout == 7.0
        assert "prompt-scan-user-input registration failed" in caplog.text


class TestPromptScanModeRefresh:
    @patch("hermes_plugin_src.capabilities.prompt_scan.call_agent_sec_cli")
    def test_scan_mode_refreshed_on_register_capabilities(
        self,
        mock_cli: MagicMock,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.delenv("PROMPT_SCANNER_HOOK_ENABLED", raising=False)
        monkeypatch.delenv("PROMPT_SCANNER_SCAN_MODE", raising=False)
        cap = PromptScanCapability()
        assert cap._scan_mode == "standard"

        monkeypatch.setenv("PROMPT_SCANNER_SCAN_MODE", "strict")
        mock_cli.return_value = _prompt_scan_result("pass")
        ctx = _RecordingHermesContext()
        config: dict[str, Any] = {
            "capabilities": {
                "prompt-scan-user-input": {
                    "enabled": True,
                    "timeout": 15,
                },
            },
        }

        register_capabilities(ctx, [cap], config)

        assert cap._scan_mode == "strict"
        assert ctx.hooks == ["pre_llm_call"]
        hook = ctx.callbacks["pre_llm_call"][0]
        assert hook(user_message="hello world") is None
        mock_cli.assert_called_once()
        cli_args = mock_cli.call_args.args[0]
        assert cli_args[cli_args.index("--mode") + 1] == "strict"


class TestPiiPostLlmCallContract:
    @patch("hermes_plugin_src.capabilities.pii_scan.call_agent_sec_cli")
    def test_post_llm_call_accepts_positional_messages_and_response(
        self,
        mock_cli: MagicMock,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        mock_cli.return_value = _pii_scan_result("pass")
        hook = _register_pii_post_llm_hook(monkeypatch)
        messages = [{"role": "user", "content": "user-secret@example.com"}]

        with caplog.at_level("ERROR", logger="agent-sec-core"):
            result = hook(messages, "assistant-reply", session_id="session-pos")

        assert result is None
        assert caplog.text == ""
        mock_cli.assert_called_once()
        assert "model_output" in mock_cli.call_args.args[0]
        assert mock_cli.call_args.kwargs["stdin"] == "assistant-reply"
        assert mock_cli.call_args.kwargs["trace_context"] == {
            "agent_name": "hermes",
            "session_id": "session-pos",
        }

    @patch("hermes_plugin_src.capabilities.pii_scan.call_agent_sec_cli")
    def test_post_llm_call_accepts_keyword_messages_and_response(
        self,
        mock_cli: MagicMock,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        mock_cli.return_value = _pii_scan_result("pass")
        hook = _register_pii_post_llm_hook(monkeypatch)
        messages = [{"role": "user", "content": "user-secret@example.com"}]

        with caplog.at_level("ERROR", logger="agent-sec-core"):
            result = hook(
                messages=messages,
                response="assistant-kw-reply",
                session_id="session-kw",
            )

        assert result is None
        assert caplog.text == ""
        mock_cli.assert_called_once()
        assert "model_output" in mock_cli.call_args.args[0]
        assert mock_cli.call_args.kwargs["stdin"] == "assistant-kw-reply"
        assert mock_cli.call_args.kwargs["trace_context"] == {
            "agent_name": "hermes",
            "session_id": "session-kw",
        }

    @patch("hermes_plugin_src.capabilities.pii_scan.call_agent_sec_cli")
    def test_post_llm_call_preserves_assistant_response_precedence(
        self,
        mock_cli: MagicMock,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        mock_cli.return_value = _pii_scan_result("pass")
        hook = _register_pii_post_llm_hook(monkeypatch)
        messages = [{"role": "user", "content": "user-secret@example.com"}]

        result = hook(
            messages,
            "fallback-response",
            assistant_response="explicit-assistant-response",
            session_id="session-prec",
        )

        assert result is None
        mock_cli.assert_called_once()
        assert mock_cli.call_args.kwargs["stdin"] == "explicit-assistant-response"

    @patch("hermes_plugin_src.capabilities.pii_scan.call_agent_sec_cli")
    def test_post_llm_call_empty_assistant_response_does_not_fallback(
        self,
        mock_cli: MagicMock,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        hook = _register_pii_post_llm_hook(monkeypatch)
        messages = [{"role": "user", "content": "user-secret@example.com"}]

        with caplog.at_level("ERROR", logger="agent-sec-core"):
            result = hook(
                messages,
                "fallback-response",
                assistant_response="",
            )

        assert result is None
        assert caplog.text == ""
        mock_cli.assert_not_called()

    @patch("hermes_plugin_src.capabilities.pii_scan.call_agent_sec_cli")
    def test_post_llm_call_does_not_scan_messages_when_response_is_none(
        self,
        mock_cli: MagicMock,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        hook = _register_pii_post_llm_hook(monkeypatch)
        messages = [{"role": "user", "content": "user-secret@example.com"}]

        with caplog.at_level("ERROR", logger="agent-sec-core"):
            assert hook(messages) is None
            assert hook(messages, None) is None
            assert hook(messages=messages, response=None) is None

        assert caplog.text == ""
        mock_cli.assert_not_called()
