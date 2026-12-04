#!/usr/bin/env python3
"""Regression tests for non-string hook attribution IDs and tool names.

Hosts can serialize absent optional fields as JSON ``null`` (or emit non-string
values) for ``session_id``, ``tool_use_id`` / ``toolCallId``, and ``tool_name``.
The shared PreTool, PostTool, and BeforeModel hook runtimes must normalize those
fields to strings instead of crashing with ``TypeError`` in optimization-state
hashing, membership checks, or warning-marker deduplication.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
COMMON_HOOKS = TESTS_DIR.parent / "adapters" / "tokenless" / "common" / "hooks"
REWRITE_HOOK = COMMON_HOOKS / "rewrite_hook.py"
RESPONSE_HOOK = COMMON_HOOKS / "compress_response_hook.py"
SCHEMA_HOOK = COMMON_HOOKS / "compress_schema_hook.py"

STRIP_ENV_KEYS = (
    "TOKENLESS_BIN",
    "TOKENLESS_AGENT_ID",
    "COSH_NG_VERSION",
    "COSH_RUNTIME",
    "QODER_PLUGIN_ROOT",
)

_SAMPLE_TOOLS = [
    {
        "name": "shell",
        "description": "Run a shell command. " * 20,
        "parameters": {
            "type": "object",
            "properties": {"command": {"type": "string"}},
        },
    }
]


class HookAttributionIdNormalizationTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="hook_attr_ids_")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.home = self.root / "home"
        self.home.mkdir()
        self.bin_dir = self.root / "bin"
        self.bin_dir.mkdir()
        self.request_log = self.root / "requests.jsonl"
        self._write_mock_tokenless()

    def _write_mock_tokenless(self) -> None:
        script = textwrap.dedent(f"""\
            #!/usr/bin/env python3
            import json
            import sys

            request = json.loads(sys.stdin.read())
            with open({str(self.request_log)!r}, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(request) + "\\n")

            op = request.get("operation")
            if op == "pre_tool":
                cmd = request["input"]["arguments"].get("command", "")
                result = {{
                    "action": "replace_arguments",
                    "output_optimization": "rtk",
                    "arguments": {{**request["input"]["arguments"], "command": f"rtk {{cmd}}"}},
                }}
            elif op == "post_tool":
                result = {{
                    "disposition": "applied",
                    "output": "compressed-output",
                }}
            elif op == "before_model":
                tools = request["input"]["tools"]
                result = {{
                    "tools": [{{**t, "description": "short"}} for t in tools],
                    "visible_markers": [],
                }}
            else:
                sys.exit(2)

            print(json.dumps({{
                "protocol_version": 2,
                "operation": op,
                "attribution": request["attribution"],
                "result": result,
            }}))
        """)
        stub = self.bin_dir / "tokenless"
        stub.write_text(script, encoding="utf-8")
        stub.chmod(stub.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    def _env(self, agent_id: str = "qoder-cli") -> dict[str, str]:
        env = {k: v for k, v in os.environ.items() if k not in STRIP_ENV_KEYS}
        env["HOME"] = str(self.home)
        env["PATH"] = f"{self.bin_dir}{os.pathsep}{env.get('PATH', '')}"
        env["TOKENLESS_AGENT_ID"] = agent_id
        return env

    def _run(
        self, script: Path, payload: dict, *, agent_id: str = "qoder-cli"
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-B", str(script)],
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
            env=self._env(agent_id),
        )

    def _recorded_requests(self) -> list[dict]:
        if not self.request_log.exists():
            return []
        return [
            json.loads(line)
            for line in self.request_log.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    def test_post_tool_handles_null_and_non_string_session_and_call_ids(self) -> None:
        cases = (
            ("null_session_id", {"session_id": None, "tool_use_id": "call-1"}),
            ("int_session_id", {"session_id": 42, "tool_use_id": "call-2"}),
            ("list_session_id", {"session_id": ["s"], "tool_use_id": "call-3"}),
            ("int_tool_use_id", {"session_id": "sess-1", "tool_use_id": 99}),
            ("list_tool_use_id", {"session_id": "sess-1", "tool_use_id": ["id"]}),
            ("null_tool_call_id", {"session_id": "sess-1", "toolCallId": None}),
        )
        for label, extra in cases:
            with self.subTest(case=label):
                self.request_log.unlink(missing_ok=True)
                payload = {
                    "tool_name": "WebFetch",
                    "tool_input": {},
                    "tool_response": "x" * 400,
                    **extra,
                }
                proc = self._run(RESPONSE_HOOK, payload)
                self.assertEqual(proc.returncode, 0, msg=proc.stderr)
                out = json.loads(proc.stdout)
                self.assertEqual(
                    out["hookSpecificOutput"]["updatedToolOutput"],
                    "compressed-output",
                )
                reqs = self._recorded_requests()
                self.assertEqual(len(reqs), 1)
                attr = reqs[0]["attribution"]
                for key in ("session_id", "tool_use_id"):
                    if key in attr:
                        self.assertIsInstance(attr[key], str)

    def test_post_tool_handles_null_and_unhashable_tool_name(self) -> None:
        for bad_name in (None, 123, ["Bash"], {"name": "Bash"}):
            with self.subTest(tool_name=bad_name):
                self.request_log.unlink(missing_ok=True)
                payload = {
                    "session_id": "sess-1",
                    "tool_use_id": "call-1",
                    "tool_name": bad_name,
                    "tool_input": {},
                    "tool_response": "y" * 400,
                }
                proc = self._run(RESPONSE_HOOK, payload)
                self.assertEqual(proc.returncode, 0, msg=proc.stderr)
                reqs = self._recorded_requests()
                self.assertEqual(len(reqs), 1)
                self.assertEqual(reqs[0]["input"]["tool_name"], "unknown")

    def test_pre_tool_and_post_tool_round_trip_with_null_session_id(self) -> None:
        pre_payload = {
            "session_id": None,
            "tool_use_id": "call-rtk-1",
            "tool_name": "Bash",
            "tool_input": {"command": "git status"},
        }
        pre_proc = self._run(REWRITE_HOOK, pre_payload)
        self.assertEqual(pre_proc.returncode, 0, msg=pre_proc.stderr)
        pre_out = json.loads(pre_proc.stdout)
        self.assertEqual(
            pre_out["hookSpecificOutput"]["updatedInput"]["command"],
            "rtk git status",
        )

        post_payload = {
            "session_id": None,
            "tool_use_id": "call-rtk-1",
            "tool_name": "Bash",
            "tool_input": {"command": "rtk git status"},
            "tool_response": {"stdout": "z" * 400},
        }
        post_proc = self._run(RESPONSE_HOOK, post_payload)
        self.assertEqual(post_proc.returncode, 0, msg=post_proc.stderr)
        reqs = self._recorded_requests()
        self.assertEqual(len(reqs), 2)
        self.assertNotIn("session_id", reqs[0]["attribution"])
        self.assertNotIn("session_id", reqs[1]["attribution"])
        self.assertEqual(reqs[1]["input"]["output_optimization"], "rtk")

    def test_pre_tool_fails_open_on_non_string_tool_use_id_and_unhashable_tool_name(self) -> None:
        for bad_id in (42, ["call-1"], {"id": "1"}, None):
            with self.subTest(tool_use_id=bad_id):
                self.request_log.unlink(missing_ok=True)
                proc = self._run(
                    REWRITE_HOOK,
                    {
                        "session_id": "sess-1",
                        "tool_use_id": bad_id,
                        "tool_name": "Bash",
                        "tool_input": {"command": "git status"},
                    },
                )
                self.assertEqual(proc.returncode, 0, msg=proc.stderr)
                self.assertEqual(proc.stdout.strip(), "{}")
                self.assertEqual(self._recorded_requests(), [])

        for bad_name in (None, ["Bash"], {"name": "Bash"}):
            with self.subTest(tool_name=bad_name):
                self.request_log.unlink(missing_ok=True)
                proc = self._run(
                    REWRITE_HOOK,
                    {
                        "session_id": "sess-1",
                        "tool_use_id": "call-name-1",
                        "tool_name": bad_name,
                        "tool_input": {"command": "git status"},
                    },
                    agent_id="qwenwork",
                )
                self.assertEqual(proc.returncode, 0, msg=proc.stderr)
                reqs = self._recorded_requests()
                self.assertEqual(len(reqs), 1)
                self.assertEqual(reqs[0]["input"]["tool_name"], "")

    def test_before_model_normalizes_null_and_non_string_attribution_ids(self) -> None:
        # 1. Missing tools: omitted session_id and null session_id must share the
        #    same "<no-session>" dedup key rather than recording literal "None".
        first = self._run(
            SCHEMA_HOOK,
            {"llm_request": {"config": {}}},
            agent_id="opencode",
        )
        self.assertEqual(first.returncode, 0, msg=first.stderr)
        self.assertIn("systemMessage", json.loads(first.stdout))

        second = self._run(
            SCHEMA_HOOK,
            {"session_id": None, "llm_request": {"config": {}}},
            agent_id="opencode",
        )
        self.assertEqual(second.returncode, 0, msg=second.stderr)
        self.assertEqual(second.stdout.strip(), "{}")

        marker = self.home / ".tokenless" / ".schema-hook-nowarn-session"
        recorded_keys = marker.read_text(encoding="utf-8").splitlines()
        self.assertEqual(recorded_keys, ["<no-session>"])

        # 2. With tools: non-string session_id and tool_use_id must be dropped
        #    from Protocol v2 attribution rather than forwarded as non-strings.
        self.request_log.unlink(missing_ok=True)
        third = self._run(
            SCHEMA_HOOK,
            {
                "session_id": 42,
                "tool_use_id": ["bad"],
                "llm_request": {"config": {"tools": _SAMPLE_TOOLS}},
            },
            agent_id="opencode",
        )
        self.assertEqual(third.returncode, 0, msg=third.stderr)
        reqs = self._recorded_requests()
        self.assertEqual(len(reqs), 1)
        self.assertEqual(reqs[0]["attribution"], {"agent_id": "opencode"})


if __name__ == "__main__":
    unittest.main()
