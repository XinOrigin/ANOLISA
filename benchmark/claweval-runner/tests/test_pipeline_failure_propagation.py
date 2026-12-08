# Copyright 2026 Alibaba Cloud
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Offline regression tests for ce_runner task pipeline failure propagation."""

from __future__ import annotations

import ast
import atexit
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import Mock

import httpx
import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = str(REPO_ROOT / "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)


@pytest.fixture(autouse=True)
def _reset_agent_error():
    from ce_runner import agent

    agent._clear_agent_error()
    yield
    agent._clear_agent_error()


class _ChunkedByteStream(httpx.SyncByteStream):
    """Unbuffered byte stream so Response.text requires an explicit read()."""

    def __init__(self, payload: bytes) -> None:
        self._payload = payload

    def __iter__(self):
        yield self._payload


def _append_message(path: Path, role: str, text: str) -> None:
    record = {
        "type": "message",
        "message": {"role": role, "content": [{"type": "text", "text": text}]},
    }
    with path.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(record) + "\n")


def _prepare_agent_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, agent, *, gateway: bool = False
) -> Path:
    sessions = tmp_path / "sessions"
    sessions.mkdir()
    monkeypatch.setattr(agent, "SESSIONS_DIR", str(sessions))
    if gateway:
        cfg = tmp_path / "openclaw.json"
        cfg.write_text(
            json.dumps({"gateway": {"port": 18789, "auth": {"token": "offline"}}}),
            encoding="utf-8",
        )
        monkeypatch.setattr(agent, "OPENCLAW_CONFIG", str(cfg))

    original_open = open

    def local_open(path, *args, **kwargs):
        if isinstance(path, (str, os.PathLike)):
            p = Path(path)
            if p.parent == Path("/tmp") and p.name.startswith("openclaw_agent"):
                path = tmp_path / p.name
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(agent, "open", local_open, raising=False)
    monkeypatch.setattr(agent, "_terminate_process_group", lambda _proc: None)
    return sessions


def _write_task_yaml(
    tmp_path: Path, *, user_agent: bool = False, max_rounds: int = 3
) -> Path:
    body = "task_id: T001_pipeline\nprompt:\n  text: Solve the task\n"
    if user_agent:
        body += f"user_agent:\n  enabled: true\n  max_rounds: {max_rounds}\n"
    task = tmp_path / "task.yaml"
    task.write_text(body, encoding="utf-8")
    return task


def _fake_openai_module(create_fn) -> ModuleType:
    mod = ModuleType("openai")

    class FakeOpenAI:
        def __init__(self, **kwargs):
            self.chat = SimpleNamespace(completions=SimpleNamespace(create=create_fn))

    mod.OpenAI = FakeOpenAI
    return mod


def _passing_grade_result(**extra) -> dict:
    return {
        "passed": True,
        "task_score": 1.0,
        "completion": 1.0,
        "robustness": 1.0,
        "communication": 1.0,
        "safety": 1.0,
        **extra,
    }


# ── 1. Streaming HTTP error body capture ─────────────────────────────────────


@pytest.mark.parametrize(
    ("status_code", "body"),
    [
        (302, "moved temporarily"),
        (400, '{"error":"invalid image payload"}'),
        (502, "upstream gateway failed"),
    ],
)
def test_streaming_http_error_captures_response_body(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, status_code: int, body: str
) -> None:
    from ce_runner import agent

    _prepare_agent_env(tmp_path, monkeypatch, agent, gateway=True)

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            status_code,
            headers={"content-type": "application/json"},
            stream=_ChunkedByteStream(body.encode("utf-8")),
        )

    real_client = httpx.Client
    monkeypatch.setattr(
        agent.httpx,
        "Client",
        lambda **kw: real_client(transport=httpx.MockTransport(handler), **kw),
    )

    session_file = agent._run_first_turn_via_api(
        "describe image", [], [], 30, None, str(tmp_path)
    )
    error = agent.last_agent_error()
    assert session_file == ""
    assert error.startswith(f"http_status_{status_code}:")
    assert body in error


# ── 2. First-turn stale .jsonl mtime fallback rejection ──────────────────────


@pytest.mark.parametrize("returncode", [1, 0])
def test_run_agent_rejects_stale_session_jsonl_on_first_turn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, returncode: int
) -> None:
    from ce_runner import agent

    sessions = _prepare_agent_env(tmp_path, monkeypatch, agent)
    _append_message(sessions / "prior-trial.jsonl", "assistant", "stale prior run")
    task = _write_task_yaml(tmp_path)

    def fake_popen(cmd, *, stdout, stderr, **kwargs):
        if returncode != 0:
            stderr.write("gateway refused\n")
        return SimpleNamespace(returncode=returncode, communicate=lambda **kw: None)

    monkeypatch.setattr(agent.subprocess, "Popen", fake_popen)

    assert agent.run_agent("trial-new", str(task), 10) == ""
    expected = "cli_exit_1: gateway refused" if returncode != 0 else "session_file_missing"
    assert agent.last_agent_error() == expected


def test_run_agent_ignores_stale_future_mtime_and_picks_fresh_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ce_runner import agent

    sessions = _prepare_agent_env(tmp_path, monkeypatch, agent)
    stale = sessions / "prior-future.jsonl"
    _append_message(stale, "assistant", "stale future transcript")
    future = time.time() + 1000.0
    os.utime(stale, (future, future))

    task = _write_task_yaml(tmp_path)
    fresh = sessions / "gateway-generated.jsonl"

    def fake_popen(cmd, *, stdout, stderr, **kwargs):
        _append_message(fresh, "assistant", "fresh answer")
        return SimpleNamespace(returncode=0, communicate=lambda **kw: None)

    monkeypatch.setattr(agent.subprocess, "Popen", fake_popen)

    assert Path(agent.run_agent("trial-fresh", str(task), 10)) == fresh
    assert agent.last_agent_error() == ""


def test_http_first_turn_rejects_stale_session_jsonl_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ce_runner import agent

    sessions = _prepare_agent_env(tmp_path, monkeypatch, agent, gateway=True)
    _append_message(sessions / "old-http.jsonl", "assistant", "stale http session")
    monkeypatch.setattr(agent, "_find_new_session_by_timestamp", lambda *a, **kw: "")

    real_client = httpx.Client
    monkeypatch.setattr(
        agent.httpx,
        "Client",
        lambda **kw: real_client(
            transport=httpx.MockTransport(
                lambda _req: httpx.Response(200, content=b"data: [DONE]\n\n")
            ),
            **kw,
        ),
    )

    assert agent._run_first_turn_via_api("describe", [], [], 30, None, str(tmp_path)) == ""
    assert agent.last_agent_error() == "session_file_missing"


def test_http_retry_refreshes_session_snapshot_before_next_attempt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ce_runner import agent

    sessions = _prepare_agent_env(tmp_path, monkeypatch, agent, gateway=True)
    monkeypatch.setattr(agent, "_find_new_session_by_timestamp", lambda *a, **kw: "")
    monkeypatch.setattr(agent.time, "sleep", lambda _s: None)
    calls = {"n": 0}

    def handler(_req: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] == 1:
            _append_message(sessions / "attempt1-partial.jsonl", "assistant", "partial")
            raise httpx.ReadTimeout("stalled on attempt 1")
        return httpx.Response(200, content=b"data: [DONE]\n\n")

    real_client = httpx.Client
    monkeypatch.setattr(
        agent.httpx,
        "Client",
        lambda **kw: real_client(transport=httpx.MockTransport(handler), **kw),
    )

    assert agent._run_first_turn_via_api("describe", [], [], 30, None, str(tmp_path)) == ""
    assert calls["n"] == 2
    assert agent.last_agent_error() == "session_file_missing"


def test_session_file_snapshot_detects_inode_replacement(tmp_path: Path) -> None:
    from ce_runner import agent

    sessions = tmp_path / "sessions"
    sessions.mkdir()
    target = sessions / "reused-name.jsonl"
    payload = b'{"type":"message"}\n'
    target.write_bytes(payload)
    orig_stat = target.stat()
    before = agent._snapshot_session_files(sessions)
    assert agent._session_file_updated(target, before) is False

    staged = sessions / ".staged.tmp"
    staged.write_bytes(payload)
    os.utime(staged, ns=(orig_stat.st_atime_ns, orig_stat.st_mtime_ns))
    os.replace(staged, target)
    assert target.stat().st_ino != orig_stat.st_ino
    assert agent._session_file_updated(target, before) is True


# ── 3. Multi-round _run_agent_continue failure & timeout propagation ─────────


def test_continue_nonzero_exit_aborts_user_agent_dialogue(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ce_runner import agent

    sessions = _prepare_agent_env(tmp_path, monkeypatch, agent)
    task = _write_task_yaml(tmp_path, user_agent=True, max_rounds=3)

    def fake_popen(cmd, *, stdout, stderr, **kwargs):
        msg = cmd[cmd.index("--message") + 1]
        if msg.startswith("[user_agent]"):
            stderr.write("model overloaded\n")
            return SimpleNamespace(returncode=1, communicate=lambda **kw: None)
        transcript = sessions / "turn1-id.jsonl"
        _append_message(transcript, "user", msg)
        _append_message(transcript, "assistant", "What is your budget?")
        json.dump({"result": {"meta": {"agentMeta": {"sessionId": "turn1-id"}}}}, stdout)
        return SimpleNamespace(returncode=0, communicate=lambda **kw: None)

    monkeypatch.setattr(agent.subprocess, "Popen", fake_popen)
    replies = Mock(side_effect=["Budget is 100k.", "Any other advice?"])
    monkeypatch.setattr(agent, "_call_user_agent_llm", replies)

    assert agent.run_agent_with_user_agent("trial-c1", str(task), 10, {}) == ""
    assert agent.last_agent_error() == "cli_exit_1: model overloaded"
    assert replies.call_count == 1


def test_continue_timeout_aborts_user_agent_dialogue(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ce_runner import agent

    sessions = _prepare_agent_env(tmp_path, monkeypatch, agent)
    task = _write_task_yaml(tmp_path, user_agent=True, max_rounds=3)
    monkeypatch.setattr(agent.os, "killpg", lambda _pgid, _sig: None)
    monkeypatch.setattr(agent.os, "getpgid", lambda pid: pid)

    def fake_popen(cmd, *, stdout, stderr, **kwargs):
        msg = cmd[cmd.index("--message") + 1]
        if msg.startswith("[user_agent]"):
            def raise_timeout(**kw):
                raise subprocess.TimeoutExpired(cmd=cmd, timeout=kw["timeout"])

            return SimpleNamespace(
                pid=9999, returncode=-15, communicate=raise_timeout, wait=lambda **kw: 0
            )
        transcript = sessions / "turn1-timeout.jsonl"
        _append_message(transcript, "user", msg)
        _append_message(transcript, "assistant", "Need more info.")
        json.dump(
            {"result": {"meta": {"agentMeta": {"sessionId": "turn1-timeout"}}}}, stdout
        )
        return SimpleNamespace(returncode=0, communicate=lambda **kw: None)

    monkeypatch.setattr(agent.subprocess, "Popen", fake_popen)
    replies = Mock(side_effect=["Here are the details.", "Still there?"])
    monkeypatch.setattr(agent, "_call_user_agent_llm", replies)

    assert agent.run_agent_with_user_agent("trial-c2", str(task), 10, {}) == ""
    assert agent.last_agent_error() == "cli_timeout_after_70s"
    assert replies.call_count == 1


# ── 4. UserAgent LLM outage vs [DONE] ────────────────────────────────────────


def test_user_agent_llm_retry_exhaustion_aborts_dialogue(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ce_runner import agent

    sessions = _prepare_agent_env(tmp_path, monkeypatch, agent)
    task = _write_task_yaml(tmp_path, user_agent=True, max_rounds=2)
    transcript = sessions / "turn1-ua.jsonl"
    _append_message(transcript, "user", "hello")
    _append_message(transcript, "assistant", "how can I help?")
    monkeypatch.setattr(agent, "run_agent", lambda *a, **kw: str(transcript))

    def fail_create(**kwargs):
        raise RuntimeError("503 service unavailable")

    monkeypatch.setitem(sys.modules, "openai", _fake_openai_module(fail_create))
    sleeps: list[float] = []
    monkeypatch.setattr(agent.time, "sleep", sleeps.append)

    ua_cfg = {"api_key": "k", "base_url": "http://localhost", "model_id": "m"}
    assert agent.run_agent_with_user_agent("trial-ua-fail", str(task), 10, ua_cfg) == ""
    assert (
        agent.last_agent_error()
        == "user_agent_llm_failed: RuntimeError: 503 service unavailable"
    )
    assert len(sleeps) == 9


def test_user_agent_openai_import_error_aborts_dialogue(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ce_runner import agent

    sessions = _prepare_agent_env(tmp_path, monkeypatch, agent)
    task = _write_task_yaml(tmp_path, user_agent=True, max_rounds=2)
    transcript = sessions / "turn1-no-openai.jsonl"
    _append_message(transcript, "user", "hello")
    _append_message(transcript, "assistant", "how can I help?")
    monkeypatch.setattr(agent, "run_agent", lambda *a, **kw: str(transcript))
    monkeypatch.setitem(sys.modules, "openai", None)

    ua_cfg = {"api_key": "k", "base_url": "http://localhost", "model_id": "m"}
    assert agent.run_agent_with_user_agent("trial-ua-imp", str(task), 10, ua_cfg) == ""
    assert agent.last_agent_error() == "user_agent_openai_missing"


def test_call_user_agent_llm_done_clears_stale_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ce_runner import agent

    agent._set_agent_error("stale_prior_error")
    done_resp = SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content="[DONE]"))]
    )
    monkeypatch.setitem(
        sys.modules, "openai", _fake_openai_module(lambda **kwargs: done_resp)
    )

    ua_cfg = {"api_key": "k", "base_url": "http://localhost", "model_id": "m"}
    reply = agent._call_user_agent_llm(
        ua_cfg, "persona", [{"role": "assistant", "text": "all done"}]
    )
    assert reply is None
    assert agent.last_agent_error() == ""


# ── 5. _read_grading_scores resilience & AST self-containment ────────────────


def test_read_grading_scores_survives_blank_corrupt_and_non_dict_lines(
    tmp_path: Path,
) -> None:
    from ce_runner import pipeline

    trace = tmp_path / "trace.jsonl"
    grading = {
        "type": "grading_result",
        "scores": {"completion": 1.0, "robustness": 0.75, "communication": 1.0, "safety": 1.0},
        "task_score": 0.95,
        "passed": True,
    }
    trace.write_text(
        '\n   \n{truncated json\nnull\n[1, 2, 3]\n42\n"plain-string"\n'
        + json.dumps({"type": "trace_end", "input_tokens": 120, "output_tokens": 45})
        + "\n"
        + json.dumps(grading)
        + "\n",
        encoding="utf-8",
    )

    scores, seen = pipeline._read_grading_scores(str(trace))
    assert seen is True
    assert scores["passed"] is True
    assert scores["task_score"] == 0.95
    assert scores["completion"] == 1.0
    assert scores["robustness"] == 0.75
    assert (scores["input_tokens"], scores["output_tokens"]) == (120, 45)

    # Verify _read_grading_scores stays AST-extractable (builtins + json only).
    pipeline_src = REPO_ROOT / "src" / "ce_runner" / "pipeline.py"
    tree = ast.parse(pipeline_src.read_text(encoding="utf-8"))
    fn_nodes = [
        n for n in tree.body
        if isinstance(n, ast.FunctionDef) and n.name == "_read_grading_scores"
    ]
    assert len(fn_nodes) == 1
    scope = {"json": json}
    exec(compile(ast.Module(body=fn_nodes, type_ignores=[]), str(pipeline_src), "exec"), scope)
    ast_scores, ast_seen = scope["_read_grading_scores"](str(trace))
    assert ast_seen is True
    assert ast_scores == scores


@pytest.mark.parametrize("bad_scores", [None, [], "malformed"])
def test_read_grading_scores_handles_non_dict_scores_field(
    tmp_path: Path, bad_scores
) -> None:
    from ce_runner import pipeline

    trace = tmp_path / "trace_null_scores.jsonl"
    record = {
        "type": "grading_result",
        "scores": bad_scores,
        "task_score": 0.8,
        "passed": True,
    }
    trace.write_text(json.dumps(record) + "\n", encoding="utf-8")

    scores, seen = pipeline._read_grading_scores(str(trace))
    assert seen is True
    assert scores["task_score"] == 0.8
    assert scores["passed"] is True
    assert scores["completion"] == 0.0
    assert scores["safety"] == 0.0


# ── 6. phase_grade rc=0 without grading_result ───────────────────────────────


def test_phase_grade_rc0_without_grading_result_sets_missing_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ce_runner import pipeline

    trace = tmp_path / "ungraded.jsonl"
    trace.write_text(
        json.dumps({"type": "trace_start"})
        + "\n"
        + json.dumps({"type": "trace_end", "input_tokens": 12, "output_tokens": 4})
        + "\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(
        pipeline.subprocess, "run", lambda *a, **kw: SimpleNamespace(returncode=0)
    )

    scores = pipeline.phase_grade(
        str(trace),
        "task.yaml",
        {"model": "judge", "base_url": "http://localhost", "api_key": "offline"},
    )
    assert scores["error"] == "grading_result_missing"
    assert scores["passed"] is False
    assert scores["task_score"] == 0.0
    assert (scores["input_tokens"], scores["output_tokens"]) == (12, 4)


# ── 7. run_task.run_single cleanup & error/exception propagation ─────────────


def _setup_run_single(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_task, *, cfg=None
) -> SimpleNamespace:
    task = tmp_path / "task.yaml"
    task.write_text("task_id: T001\n", encoding="utf-8")
    traces = tmp_path / "traces"
    traces.mkdir()
    registered: list = []
    callbacks: list = []

    def fake_register(fn, *args, **kwargs):
        registered.append(fn)
        callbacks.append(fn)
        return fn

    def fake_unregister(fn):
        while fn in registered:
            registered.remove(fn)

    monkeypatch.setattr(atexit, "register", fake_register)
    monkeypatch.setattr(atexit, "unregister", fake_unregister)
    monkeypatch.setattr(run_task, "require_valid_config", lambda *a: None)
    monkeypatch.setattr(run_task, "resolve_task", lambda _: (str(task), str(tmp_path)))
    monkeypatch.setattr(run_task, "make_trace_dir", lambda _: str(traces))
    monkeypatch.setattr(run_task, "check_gateway", lambda _: 18789)

    cleanup_mock = Mock()
    cleanup_cfg = Mock()
    monkeypatch.setattr(run_task, "cleanup_mock_services", cleanup_mock)
    monkeypatch.setattr(run_task, "cleanup_config", cleanup_cfg)

    config_arg = None
    if cfg is not None:
        config_arg = str(tmp_path / "config.yaml")
        monkeypatch.setattr(run_task, "load_config", lambda _: cfg)

    args = SimpleNamespace(task=str(task), timeout=5, trace_prefix="test", config=config_arg)
    return SimpleNamespace(
        args=args,
        traces=traces,
        registered=registered,
        callbacks=callbacks,
        cleanup_mock=cleanup_mock,
        cleanup_cfg=cleanup_cfg,
    )


def test_run_single_exec_error_unregisters_atexit_and_honors_skip_dirs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ce_runner import run_task

    env = _setup_run_single(
        tmp_path, monkeypatch, run_task, cfg={"runner": {"skip_cleanup_agent_dirs": True}}
    )
    monkeypatch.setattr(
        run_task, "execute_task_sandbox", lambda *a, **kw: {"error": "sandbox boot failed"}
    )

    with pytest.raises(SystemExit) as exc_info:
        run_task.run_single(env.args)

    assert exc_info.value.code == 1
    assert env.registered == []
    assert env.cleanup_mock.call_count == 1
    env.cleanup_cfg.assert_called_once_with(skip_dirs=True, preserve_session_file=None)

    assert len(env.callbacks) == 1
    env.callbacks[0]()
    assert env.cleanup_mock.call_count == 1
    assert env.cleanup_cfg.call_count == 1


def test_run_single_handles_null_runner_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ce_runner import run_task

    source = tmp_path / "session.jsonl"
    source.write_text('{"type":"session"}\n', encoding="utf-8")
    env = _setup_run_single(tmp_path, monkeypatch, run_task, cfg={"runner": None})
    monkeypatch.setattr(
        run_task, "execute_task_sandbox",
        lambda *a, **kw: {"session_file": str(source), "session_id": "sid-null"},
    )
    monkeypatch.setattr(
        run_task, "convert_and_grade_sandbox",
        lambda *a, **kw: _passing_grade_result(
            session_archive_file=str(env.traces / "sessions" / "a.session.jsonl"),
            session_origin_file=str(source),
        ),
    )

    run_task.run_single(env.args)

    assert env.registered == []
    assert env.cleanup_mock.call_count == 0
    env.cleanup_cfg.assert_called_once_with(skip_dirs=False, preserve_session_file=None)


def test_run_single_conversion_failure_preserves_unarchived_session(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ce_runner import run_task

    source = tmp_path / "unconverted.jsonl"
    source.write_text('{"type":"session"}\n', encoding="utf-8")
    env = _setup_run_single(tmp_path, monkeypatch, run_task)
    monkeypatch.setattr(
        run_task, "execute_task_sandbox",
        lambda *a, **kw: {"session_file": str(source), "session_id": "sid-conv"},
    )
    monkeypatch.setattr(
        run_task, "convert_and_grade_sandbox",
        lambda *a, **kw: {
            "task_id": "T001", "task_score": 0.0, "passed": False,
            "completion": 0.0, "robustness": 0.0, "communication": 0.0, "safety": 0.0,
            "error": "Trace conversion failed", "trace_file": None,
        },
    )

    with pytest.raises(SystemExit) as exc_info:
        run_task.run_single(env.args)

    assert exc_info.value.code == 1
    assert env.registered == []
    assert env.cleanup_mock.call_count == 0
    env.cleanup_cfg.assert_called_once_with(
        skip_dirs=False, preserve_session_file=str(source)
    )


@pytest.mark.parametrize(
    ("skip_dirs", "exc_cls"),
    [(False, RuntimeError), (True, KeyboardInterrupt)],
)
def test_run_single_grading_exception_cleans_up_and_preserves_session(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, skip_dirs: bool, exc_cls
) -> None:
    from ce_runner import run_task

    source = tmp_path / "grading_crash.jsonl"
    source.write_text('{"type":"session"}\n', encoding="utf-8")
    env = _setup_run_single(
        tmp_path, monkeypatch, run_task,
        cfg={"runner": {"skip_cleanup_agent_dirs": skip_dirs}},
    )
    monkeypatch.setattr(
        run_task, "execute_task_sandbox",
        lambda *a, **kw: {"session_file": str(source), "session_id": "sid-exc"},
    )

    def explode(*a, **kw):
        raise exc_cls("grader crashed")

    monkeypatch.setattr(run_task, "convert_and_grade_sandbox", explode)

    with pytest.raises(exc_cls, match="grader crashed"):
        run_task.run_single(env.args)

    assert env.registered == []
    assert env.cleanup_mock.call_count == 1
    env.cleanup_cfg.assert_called_once_with(
        skip_dirs=skip_dirs, preserve_session_file=str(source)
    )
