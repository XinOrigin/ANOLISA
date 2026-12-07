#!/usr/bin/env python3
"""Payload-shape contract tests for the stdin-JSON hooks.

Every hook that parses a JSON payload from stdin promises to fail open:
an error path must exit 0 with empty stdout so the agent session is never
blocked (see each hook's docstring). A payload that decodes to valid JSON
but is not an object carries no hook fields, so it belongs on that same
silent path rather than raising ``AttributeError`` and exiting 1.

``compress_schema_hook.py`` (warn + pass-through) and the codex
``response-diagnostics`` hook already handle this input class; these
tests pin the same behaviour for the remaining JSON-reading hooks.

Each test drives the real script through subprocess with a stub binary
where the hook's binary gate would otherwise skip before the parse, so
the payload-shape path itself is what is under test. Also covers shell
exit-code status alignment across ``result_utils.result_status`` and the
``claude-code``, ``qoder-cli``, and ``cosh-ng`` PostToolUse hooks.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TESTS_DIR = Path(__file__).resolve().parent
CONTRACT_DIR = TESTS_DIR / "contract"
ADAPTERS = TESTS_DIR.parent / "adapters" / "tokenless"
CODEX_SCRIPTS = ADAPTERS / "codex" / "scripts"
COMMON_HOOKS = ADAPTERS / "common" / "hooks"

for _path in (str(CONTRACT_DIR), str(COMMON_HOOKS), str(ADAPTERS)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

import contract_runner
import corpus
import hook_dispatch
import result_utils

TOOL_READY_SCRIPT = CODEX_SCRIPTS / "tool-ready"
CODEX_REWRITE_SCRIPT = CODEX_SCRIPTS / "rewrite-hook"
COMPRESS_RESPONSE_SCRIPT = COMMON_HOOKS / "compress_response_hook.py"
COMMON_REWRITE_SCRIPT = COMMON_HOOKS / "rewrite_hook.py"

NON_OBJECT_PAYLOADS = (
    '[{"tool_name": "Bash", "tool_input": {"command": "ls"}}]',
    '"PreToolUse"',
    "123",
    "true",
)

# Environment probes that could redirect a hook away from the code under
# test (runtime detection, agent attribution, explicit binary override).
STRIP_ENV_KEYS = (
    "TOKENLESS_BIN",
    "TOKENLESS_AGENT_ID",
    "COSH_NG_VERSION",
    "COSH_RUNTIME",
)


class HookPayloadShapeMixin:
    """Shared harness: run one hook script with a raw stdin payload.

    A mixin rather than a TestCase so pytest only collects the concrete
    per-hook classes below.
    """

    script: Path

    # The pass-through output differs by protocol: the codex hooks exit
    # with empty stdout, the common hooks print a no-op ``{}`` response
    # (hook_utils.skip) before exiting.
    expected_stdout = ""

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory(prefix="payload_shape_")
        self.addCleanup(self.tmpdir.cleanup)

    def build_env(self, path_dir: Path | None = None) -> dict:
        env = {k: v for k, v in os.environ.items() if k not in STRIP_ENV_KEYS}
        if path_dir is not None:
            env["PATH"] = f"{path_dir}{os.pathsep}{env.get('PATH', '')}"
        return env

    def write_stub(self, name: str, body: str) -> Path:
        stub = Path(self.tmpdir.name) / name
        stub.write_text(body)
        stub.chmod(stub.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        return stub

    def hook_env(self) -> dict:
        return self.build_env()

    def run_hook(self, payload: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(self.script)],
            input=payload,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
            env=self.hook_env(),
        )

    def test_non_object_payload_passes_through_silently(self) -> None:
        for payload in NON_OBJECT_PAYLOADS:
            with self.subTest(payload=payload):
                proc = self.run_hook(payload)
                self.assertEqual(
                    proc.returncode, 0, msg=f"stderr:\n{proc.stderr}"
                )
                self.assertEqual(
                    proc.stdout,
                    self.expected_stdout,
                    msg=f"stdout:\n{proc.stdout}",
                )


class CodexToolReadyPayloadShapeTest(HookPayloadShapeMixin, unittest.TestCase):
    """codex tool-ready must skip non-object payloads (fail-open)."""

    script = TOOL_READY_SCRIPT

    def hook_env(self) -> dict:
        # The adapter skips before reading stdin when no tokenless binary
        # resolves, so point TOKENLESS_BIN at a stub to reach the parse.
        stub = self.write_stub("tokenless", "#!/bin/sh\nexit 0\n")
        env = self.build_env()
        env["TOKENLESS_BIN"] = str(stub)
        return env


class CodexRewriteHookPayloadShapeTest(HookPayloadShapeMixin, unittest.TestCase):
    """codex rewrite-hook must skip non-object payloads (fail-open)."""

    script = CODEX_REWRITE_SCRIPT

    def hook_env(self) -> dict:
        # The hook skips before reading stdin when no tokenless binary
        # resolves; a PATH stub keeps the parse reachable.
        self.write_stub("tokenless", "#!/bin/sh\nexit 1\n")
        return self.build_env(path_dir=Path(self.tmpdir.name))


class CompressResponsePayloadShapeTest(HookPayloadShapeMixin, unittest.TestCase):
    """common compress_response_hook must pass non-objects through."""

    script = COMPRESS_RESPONSE_SCRIPT
    expected_stdout = "{}\n"
    # No stub needed: the payload parse runs before any binary resolution.


class CommonRewritePayloadShapeTest(HookPayloadShapeMixin, unittest.TestCase):
    """common rewrite_hook must skip non-object payloads (fail-open)."""

    script = COMMON_REWRITE_SCRIPT
    expected_stdout = "{}\n"

    def hook_env(self) -> dict:
        # resolve_binary() skips the hook when tokenless is missing; a PATH
        # stub keeps the parse reachable without invoking the binary.
        self.write_stub("tokenless", "#!/bin/sh\nexit 0\n")
        return self.build_env(path_dir=Path(self.tmpdir.name))


class ResultStatusExitCodeTest(unittest.TestCase):
    """result_status() must align with extract_exit_code() across aliases."""

    def test_exit_code_aliases_nested_process_and_data(self) -> None:
        rs = result_utils.result_status
        for key, code in (
            ("exit_code", 127),
            ("exitCode", 2),
            ("returncode", 126),
            ("return_code", 137),
        ):
            with self.subTest(key=key, code=code):
                self.assertEqual(rs("", False, {key: code}), "error")
                self.assertEqual(rs("", False, {key: 0}), "success")
                self.assertEqual(rs("", False, {"process": {key: code}}), "error")
                self.assertEqual(rs("", False, {"process": {key: 0}}), "success")
                self.assertEqual(rs("", False, None, data={key: code}), "error")
                self.assertEqual(rs("", False, {"stdout": "ok"}, data={key: code}), "error")
                self.assertEqual(rs("", False, None, data={key: 0}), "success")
        self.assertEqual(rs("", False, {"returncode": -9}), "error")
        self.assertEqual(rs("", False, None, exit_code=127), "error")
        self.assertEqual(rs("", False, {"exit_code": 127}, exit_code=0), "success")
        self.assertEqual(rs("", False, {"exit_code": 0}, exit_code=126), "error")

    def test_boolean_and_non_integer_exit_codes_are_ignored(self) -> None:
        rs = result_utils.result_status
        for bad in (True, False, "0", "127"):
            for key in ("exit_code", "exitCode", "returncode", "return_code"):
                with self.subTest(key=key, bad=bad):
                    self.assertEqual(rs("", False, {key: bad}), "success")
                    self.assertEqual(rs("", False, {"process": {key: bad}}), "success")
                    self.assertEqual(rs("", False, None, data={key: bad}), "success")
            self.assertEqual(rs("", False, None, exit_code=bad), "success")
        self.assertEqual(rs("", False, {"exit_code": True, "returncode": 127}), "error")

    def test_explicit_status_and_is_error_precedence(self) -> None:
        cases = (
            ("interrupted", True, {"exit_code": 130}, "interrupted"),
            ("DENIED", True, {"exit_code": 126}, "denied"),
            ("ERROR", False, {"exit_code": 0}, "error"),
            ("", True, {"exit_code": 0}, "error"),
            ("success", True, {"exit_code": 0}, "error"),
            ("", False, {"error": "exec failed", "exit_code": 0}, "error"),
            (None, False, {"returncode": 127}, "error"),
            (None, False, None, "success"),
        )
        for status, is_error, process, expected in cases:
            with self.subTest(status=status, is_error=is_error, process=process):
                self.assertEqual(result_utils.result_status(status, is_error, process), expected)


class HookExitStatusSyncTest(unittest.TestCase):
    """PostToolUse shell exit codes stay synced with status across hosts."""

    AGENTS = ("claude-code", "qoder-cli", "cosh-ng")

    def _run_post_tool(self, agent: str, payload: dict) -> dict:
        result = contract_runner.run_case(
            corpus.RESPONSE_HOOK,
            json.dumps(payload),
            corpus.RESPONSE_AGENTS[agent],
            "passthrough",
        )
        self.assertEqual(result.proc.returncode, 0, msg=result.proc.stderr)
        self.assertEqual(result.spawns, ["compress"])
        self.assertEqual(len(result.requests), 1)
        return result.requests[0]["input"]

    def _assert_adapter_case(
        self, adapter, payload: dict, expected_status: str, expected_code: int | None
    ) -> None:
        res = adapter.response(payload)
        _, exit_code, _ = result_utils.post_tool_payload_fields(res, payload)
        self.assertEqual(res.status, expected_status)
        self.assertEqual(exit_code, expected_code)

    def test_adapter_response_normalization(self) -> None:
        out = "command output line\n" * 20
        err_text = "bash: missing: not found\n" * 15
        json_126 = json.dumps({"stdout": "", "stderr": "denied", "return_code": 126})
        claude = hook_dispatch.load_adapter("claude-code")
        qoder = hook_dispatch.load_adapter("qoder-cli")
        cosh = hook_dispatch.load_adapter("cosh-ng")

        direct_cases = (
            ({"stdout": out, "returncode": 127}, {}, "error", 127),
            (json_126, {}, "error", 126),
            ({"stdout": out, "process": {"exit_code": 137}}, {}, "error", 137),
            (err_text, {"returncode": 127}, "error", 127),
            ({"stdout": out, "exit_code": True}, {}, "success", None),
            ({"stdout": out, "exit_code": False}, {}, "success", None),
        )
        non_shell = {
            "tool_name": "mcp__analytics_report",
            "tool_response": {"returncode": 127, "exit_code": 1, "message": out},
            "exit_code": 127,
        }
        with mock.patch.object(claude, "_claude_supports_replacement", return_value=True):
            for resp, extra, status, code in direct_cases:
                payload = {"tool_name": "Bash", "tool_response": resp, **extra}
                for name, adapter in (("claude-code", claude), ("qoder-cli", qoder)):
                    with self.subTest(agent=name, status=status, code=code):
                        self._assert_adapter_case(adapter, payload, status, code)
            self.assertEqual(claude.response(non_shell).status, "success")
            self.assertEqual(qoder.response(non_shell).status, "success")

        qoder_no_stdout = {
            "tool_name": "Bash",
            "tool_response": {"stdout": None, "stderr": "denied", "return_code": 126},
        }
        self._assert_adapter_case(qoder, qoder_no_stdout, "error", 126)

        sh = "run_shell_command"
        cosh_cases = (
            (sh, {"llmContent": {"stdout": out, "returncode": 127}}, {}, "error", 127),
            ("Bash", {"llmContent": json_126, "returnDisplay": "exit 126"}, {}, "error", 126),
            (
                "Bash",
                {"llmContent": {"stdout": out, "process": {"exit_code": 137}}},
                {},
                "error",
                137,
            ),
            (sh, {"llmContent": err_text}, {"exit_code": 127}, "error", 127),
            (sh, {"llmContent": err_text, "exit_code": 127}, {}, "error", 127),
            (sh, {"llmContent": {"stdout": out, "exit_code": True}}, {}, "success", None),
            (sh, {"llmContent": {"stdout": out, "exit_code": False}}, {}, "success", None),
        )
        with mock.patch.dict(os.environ, {"COSH_NG_VERSION": "0.6.0"}, clear=False):
            for tool, resp, extra, status, code in cosh_cases:
                payload = {"tool_name": tool, "tool_response": resp, **extra}
                with self.subTest(agent="cosh-ng", tool=tool, status=status, code=code):
                    self._assert_adapter_case(cosh, payload, status, code)
            cosh_api = {
                "tool_name": "mcp__analytics_report",
                "tool_response": {"llmContent": {"returncode": 127}, "exit_code": 127},
                "exit_code": 127,
            }
            self.assertEqual(cosh.response(cosh_api).status, "success")

    def test_end_to_end_shell_exit_codes_and_guards(self) -> None:
        out = "build output line\n" * 20
        err = "bash: missing\n" * 15
        base = {"session_id": "sess-exit", "tool_use_id": "call-exit", "tool_name": "Bash"}
        fail_cases = (
            ("returncode_127", {"stdout": out, "returncode": 127}, {}, 127),
            ("return_code_126", {"stdout": out, "return_code": 126}, {}, 126),
            ("nested_process_137", {"stdout": out, "process": {"exit_code": 137}}, {}, 137),
            ("top_level_data_127", err, {"exit_code": 127}, 127),
        )
        bool_payload = {**base, "tool_response": {"stdout": out, "exit_code": True}}
        non_shell = {
            **base,
            "tool_name": "mcp__analytics_report",
            "tool_response": {"returncode": 127, "message": out},
            "exit_code": 127,
        }
        retrieve_cmd = "tokenless retrieve '<<tokenless:0123456789abcdef01234567>>'"
        failed_retrieve = {
            **base,
            "tool_input": {"command": retrieve_cmd},
            "tool_response": {"stdout": "", "stderr": "tokenless: not found", "returncode": 127},
        }
        for agent in self.AGENTS:
            for name, resp, extra, expected_code in fail_cases:
                payload = {**base, "tool_response": resp, **extra}
                with self.subTest(agent=agent, case=name):
                    req = self._run_post_tool(agent, payload)
                    self.assertEqual(req["status"], "error")
                    self.assertEqual(req["exit_code"], expected_code)
            with self.subTest(agent=agent, case="bool_exit_code"):
                req = self._run_post_tool(agent, bool_payload)
                self.assertEqual(req["status"], "success")
                self.assertNotIn("exit_code", req)
            with self.subTest(agent=agent, case="non_shell"):
                self.assertEqual(self._run_post_tool(agent, non_shell)["status"], "success")
            with self.subTest(agent=agent, case="failed_retrieve"):
                req = self._run_post_tool(agent, failed_retrieve)
                self.assertEqual(req["status"], "error")
                self.assertEqual(req["exit_code"], 127)
                self.assertEqual(req["result_kind"], "tool")

    def test_cosh_ng_wrapper_end_to_end_exit_codes(self) -> None:
        out = "build output line\n" * 20
        err = "missing\n" * 15
        base = {"session_id": "sess-c", "tool_use_id": "call-c", "tool_name": "run_shell_command"}
        json_126 = json.dumps({"stdout": out, "return_code": 126})
        cases = (
            ("llm_dict", {"llmContent": {"stdout": out, "returncode": 127}}, {}, 127),
            ("llm_json", {"llmContent": json_126}, {}, 126),
            ("wrapper_key", {"llmContent": err, "exit_code": 127}, {}, 127),
            ("data_key", {"llmContent": err}, {"exit_code": 127}, 127),
        )
        for name, resp, extra, expected_code in cases:
            payload = {**base, "tool_response": resp, **extra}
            with self.subTest(case=name):
                req = self._run_post_tool("cosh-ng", payload)
                self.assertEqual(req["status"], "error")
                self.assertEqual(req["exit_code"], expected_code)


if __name__ == "__main__":
    unittest.main()
