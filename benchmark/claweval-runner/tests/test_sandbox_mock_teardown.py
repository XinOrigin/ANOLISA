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

"""Offline teardown tests for sandbox, Docker client, and mock services."""

from __future__ import annotations

import json
import socket
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest


def _ensure_runner_src() -> None:
    src_dir = str(Path(__file__).resolve().parents[1] / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)


def _setup_sandbox_execution(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    inject_error: BaseException | None = None,
    cleanup_side_effect: Callable[[int], None] | None = None,
    stop_error: BaseException | None = None,
) -> SimpleNamespace:
    _ensure_runner_src()
    from ce_runner import infra as infra_mod
    from ce_runner import sandbox as sandbox_mod
    from ce_runner import session_trace_converter as conv_mod

    task_dir = tmp_path / "task"
    task_dir.mkdir(parents=True)
    task_yaml = task_dir / "task.yaml"
    task_yaml.write_text("task_id: T_SANDBOX\nservices: []\n", encoding="utf-8")
    trace_dir = tmp_path / "traces"
    trace_dir.mkdir()

    events: list[str] = []
    warnings: list[str] = []
    cleanup_calls = 0
    task_def = SimpleNamespace(
        task_id="T_SANDBOX", sandbox_files=[], sandbox_grader_files=[], local_grader_files=[]
    )

    class FakeSandboxRunner:
        def __init__(self, _cfg: Any) -> None:
            pass

        def start_container(self, run_id: str) -> Any:
            events.append("start_container")
            return SimpleNamespace(sandbox_url="http://127.0.0.1:9999", run_id=run_id)

        def inject_files(self, _handle: Any, _task_def: Any, task_dir: str = "") -> int:
            events.append("inject_files")
            if inject_error is not None:
                raise inject_error
            return 0

        def inject_grader_files(self, _handle: Any, _task_def: Any, task_dir: str = "") -> int:
            return 0

        def stop_container(self, _handle: Any) -> None:
            events.append("stop_container")
            if stop_error is not None:
                raise stop_error

    for mod_name in (
        "claw_eval",
        "claw_eval.config",
        "claw_eval.models",
        "claw_eval.models.task",
        "claw_eval.runner",
        "claw_eval.runner.sandbox_runner",
    ):
        monkeypatch.setitem(sys.modules, mod_name, ModuleType(mod_name))

    sys.modules["claw_eval.config"].SandboxConfig = lambda image: SimpleNamespace(image=image)
    sys.modules["claw_eval.models.task"].TaskDefinition = SimpleNamespace(
        from_yaml=lambda _path: task_def
    )
    sys.modules["claw_eval.runner.sandbox_runner"].SandboxRunner = FakeSandboxRunner

    def fake_cleanup() -> None:
        nonlocal cleanup_calls
        cleanup_calls += 1
        events.append("cleanup_mock_services")
        if cleanup_side_effect is not None:
            cleanup_side_effect(cleanup_calls)

    def fake_audit(_task_data: dict[str, Any]) -> dict[str, Any]:
        events.append("fetch_audit_data")
        return {"calendar": {"calls": []}}

    monkeypatch.setattr(infra_mod, "configure_tools", lambda *_a, **_kw: ("agent1", None, None))
    monkeypatch.setattr(infra_mod, "cleanup_mock_services", fake_cleanup)
    monkeypatch.setattr(infra_mod, "reset_services", lambda *_a, **_kw: None)
    monkeypatch.setattr(
        infra_mod, "start_mock_services", lambda *_a, **_kw: events.append("start_mock_services")
    )
    monkeypatch.setattr(infra_mod, "restart_gateway", lambda *_a, **_kw: True)
    monkeypatch.setattr(
        sandbox_mod, "run_agent", lambda *_a, **_kw: str(tmp_path / "session.jsonl")
    )
    monkeypatch.setattr(
        sandbox_mod, "collect_env_snapshot", lambda *_a, **_kw: {"cmd:ok": {"exit_code": 0}}
    )
    monkeypatch.setattr(sandbox_mod, "log", warnings.append)
    monkeypatch.setattr(conv_mod, "fetch_audit_data", fake_audit)

    def run() -> dict[str, Any]:
        return sandbox_mod.execute_task_sandbox(str(task_yaml), str(task_dir), str(trace_dir), {})

    return SimpleNamespace(run=run, events=events, warnings=warnings)


def _setup_sandbox_helpers(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    _ensure_runner_src()
    from ce_runner import sandbox_helpers

    events: list[tuple[str, tuple[Any, ...], dict[str, Any]]] = []
    failures: dict[str, BaseException] = {}
    warnings: list[str] = []

    def action(name: str, result: Any = None) -> Callable[..., Any]:
        def called(*args: Any, **kwargs: Any) -> Any:
            events.append((name, args, kwargs))
            if name in failures:
                raise failures[name]
            return result

        return called

    client = SimpleNamespace(close=action("close"))
    container = SimpleNamespace(stop=action("stop"), remove=action("remove"), client=client)
    client.containers = SimpleNamespace(run=action("create", container))

    for mod_name in ("docker", "claw_eval", "claw_eval.runner", "claw_eval.runner.sandbox_runner"):
        monkeypatch.setitem(sys.modules, mod_name, ModuleType(mod_name))

    sys.modules["docker"].from_env = lambda: client
    sys.modules["claw_eval.runner.sandbox_runner"].ContainerHandle = (
        lambda **kwargs: SimpleNamespace(**kwargs)
    )
    monkeypatch.setattr(sandbox_helpers, "log", warnings.append)
    monkeypatch.setattr(sandbox_helpers, "_wait_healthy", action("health"))
    monkeypatch.setattr(sandbox_helpers, "_probe_exec", action("probe"))
    monkeypatch.setattr(sandbox_helpers.time, "sleep", action("sleep"))
    return SimpleNamespace(
        module=sandbox_helpers,
        events=events,
        failures=failures,
        warnings=warnings,
        container=container,
    )


def _write_mock_task_yaml(
    tmp_path: Path,
    *,
    services: list[dict[str, Any]] | None = None,
    tools: list[dict[str, Any]] | None = None,
    tool_endpoints: list[dict[str, Any]] | None = None,
) -> Path:
    task_dir = tmp_path / "tasks" / "T_MOCK"
    task_dir.mkdir(parents=True, exist_ok=True)
    task_yaml = task_dir / "task.yaml"
    payload = {
        "task_id": "T_MOCK",
        "services": services or [],
        "tools": tools or [],
        "tool_endpoints": tool_endpoints or [],
    }
    task_yaml.write_text(json.dumps(payload), encoding="utf-8")
    return task_yaml


class _FakeProcess:
    def __init__(
        self,
        *,
        returncode: int | None = None,
        terminate_error: BaseException | None = None,
        wait_side_effects: list[Any] | None = None,
    ) -> None:
        self._returncode = returncode
        self._terminate_error = terminate_error
        self._wait_side_effects = list(wait_side_effects or [])
        self.events: list[Any] = []

    def poll(self) -> int | None:
        self.events.append("poll")
        return self._returncode

    def terminate(self) -> None:
        self.events.append("terminate")
        if self._terminate_error is not None:
            raise self._terminate_error

    def kill(self) -> None:
        self.events.append("kill")

    def wait(self, timeout: float | None = None) -> int:
        self.events.append(("wait", timeout))
        if self._wait_side_effects:
            effect = self._wait_side_effects.pop(0)
            if isinstance(effect, BaseException):
                raise effect
            return int(effect)
        return 0


def test_execute_task_sandbox_cleanup_oserror_stops_container_and_preserves_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Teardown OSError in cleanup_mock_services still stops container and keeps result."""

    def fail_on_teardown(call_idx: int) -> None:
        if call_idx == 2:
            raise OSError("ps unavailable")

    ctx = _setup_sandbox_execution(tmp_path, monkeypatch, cleanup_side_effect=fail_on_teardown)
    res = ctx.run()

    assert "error" not in res
    assert res["task_id"] == "T_SANDBOX"
    assert res["session_file"] == str(tmp_path / "session.jsonl")
    assert res["env_snapshot_path"] and Path(res["env_snapshot_path"]).is_file()
    assert res["audit_data_path"] and Path(res["audit_data_path"]).is_file()
    assert ctx.events == [
        "start_container",
        "inject_files",
        "cleanup_mock_services",
        "start_mock_services",
        "fetch_audit_data",
        "cleanup_mock_services",
        "stop_container",
    ]
    assert any("cleanup_mock_services failed: ps unavailable" in w for w in ctx.warnings)


def test_execute_task_sandbox_preserves_primary_error_when_teardown_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Primary inject_files failure is never masked when teardown raises errors."""

    def always_fail(_call_idx: int) -> None:
        raise OSError("cleanup failed")

    ctx = _setup_sandbox_execution(
        tmp_path,
        monkeypatch,
        inject_error=RuntimeError("inject boom"),
        cleanup_side_effect=always_fail,
        stop_error=RuntimeError("stop failed"),
    )
    res = ctx.run()

    assert res == {"task_id": "T_SANDBOX", "error": "inject boom"}
    assert ctx.events == [
        "start_container",
        "inject_files",
        "cleanup_mock_services",
        "stop_container",
    ]
    assert any("cleanup_mock_services failed: cleanup failed" in w for w in ctx.warnings)
    assert any("stop_container(" in w and "stop failed" in w for w in ctx.warnings)


def test_execute_task_sandbox_cleanup_interrupt_still_stops_container_and_reraises(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """KeyboardInterrupt in cleanup_mock_services still stops container and re-raises."""
    interrupt = KeyboardInterrupt("stop requested")

    def interrupt_on_teardown(call_idx: int) -> None:
        if call_idx == 2:
            raise interrupt

    ctx = _setup_sandbox_execution(tmp_path, monkeypatch, cleanup_side_effect=interrupt_on_teardown)
    with pytest.raises(KeyboardInterrupt) as raised:
        ctx.run()

    assert raised.value is interrupt
    assert ctx.events[-2:] == ["cleanup_mock_services", "stop_container"]
    assert any("cleanup_mock_services failed: stop requested" in w for w in ctx.warnings)

    # Interrupt in finally: must also propagate when try: raised a normal Exception.
    interrupt_after_err = KeyboardInterrupt("ctrl-c during error cleanup")

    def raise_interrupt(_idx: int) -> None:
        raise interrupt_after_err

    ctx_err = _setup_sandbox_execution(
        tmp_path / "primary_exc",
        monkeypatch,
        inject_error=RuntimeError("inject boom"),
        cleanup_side_effect=raise_interrupt,
    )
    with pytest.raises(KeyboardInterrupt) as raised_err:
        ctx_err.run()
    assert raised_err.value is interrupt_after_err
    assert ctx_err.events == [
        "start_container",
        "inject_files",
        "cleanup_mock_services",
        "stop_container",
    ]


@pytest.mark.parametrize(
    ("stage", "error_cls", "expected_events"),
    [
        ("create", RuntimeError, ["create", "close"]),
        ("health", TimeoutError, ["create", "health", "stop", "remove", "close", "sleep"]),
        (
            "probe",
            KeyboardInterrupt,
            ["create", "health", "probe", "stop", "remove", "close", "sleep"],
        ),
    ],
)
def test_start_sandbox_container_closes_docker_client_on_failure(
    monkeypatch: pytest.MonkeyPatch,
    stage: str,
    error_cls: type[BaseException],
    expected_events: list[str],
) -> None:
    """start_sandbox_container closes DockerClient on create, health, and probe failure."""
    ctx = _setup_sandbox_helpers(monkeypatch)
    failure = error_cls(f"{stage} failed")
    ctx.failures[stage] = failure

    with pytest.raises(error_cls) as raised:
        ctx.module.start_sandbox_container("image", "trial-1", 9200)

    assert raised.value is failure
    assert [name for name, _, _ in ctx.events] == expected_events


@pytest.mark.parametrize("failure_stage", [None, "stop", "remove", "close", "close_interrupt"])
def test_stop_sandbox_container_closes_container_client(
    monkeypatch: pytest.MonkeyPatch, failure_stage: str | None
) -> None:
    """stop_sandbox_container closes container.client across healthy and failing paths."""
    ctx = _setup_sandbox_helpers(monkeypatch)
    handle = SimpleNamespace(container=ctx.container, run_id="trial-2")

    if failure_stage == "close_interrupt":
        interrupt = KeyboardInterrupt("close interrupted")
        ctx.failures["close"] = interrupt
        with pytest.raises(KeyboardInterrupt) as raised:
            ctx.module.stop_sandbox_container(handle)
        assert raised.value is interrupt
        assert [name for name, _, _ in ctx.events] == ["stop", "remove", "close", "sleep"]
        assert any("close_sandbox_client(trial-2): close interrupted" in w for w in ctx.warnings)
        return

    if failure_stage is not None:
        ctx.failures[failure_stage] = RuntimeError(f"{failure_stage} failed")

    ctx.module.stop_sandbox_container(handle)
    expected = ["stop", "remove", "close"] if failure_stage == "remove" else [
        "stop", "remove", "close", "sleep",
    ]
    assert [name for name, _, _ in ctx.events] == expected
    expected_warning = {
        "stop": "stop_sandbox_container(trial-2): stop failed",
        "remove": "remove_sandbox_container(trial-2): remove failed",
        "close": "close_sandbox_client(trial-2): close failed",
    }.get(failure_stage or "")
    if expected_warning:
        assert any(expected_warning in w for w in ctx.warnings)


def test_audit_http_server_stop_closes_socket_joins_thread_rebinds_and_idempotent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AuditHTTPServer.stop() closes socket, joins thread, allows re-bind, and is idempotent."""
    _ensure_runner_src()
    from ce_runner import mcp_mock_services

    manager = mcp_mock_services.MockServiceManager(_write_mock_task_yaml(tmp_path))
    audit = mcp_mock_services.AuditHTTPServer(manager, port=0)

    audit.start()
    try:
        raw_server, raw_thread = audit.server, audit.thread
        assert raw_server is not None and raw_thread is not None
        bound_port = raw_server.server_address[1]
        assert bound_port > 0
        assert raw_server.socket.fileno() != -1
        assert raw_thread.is_alive()

        audit.stop()

        assert audit.server is None and audit.thread is None
        assert raw_server.socket.fileno() == -1
        assert not raw_thread.is_alive()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe_sock:
            probe_sock.bind(("127.0.0.1", bound_port))
        audit.stop()  # Idempotent second stop
    finally:
        audit.stop()

    created_servers: list[Any] = []
    real_http_server = mcp_mock_services.HTTPServer

    def tracking_http_server(*args: Any, **kwargs: Any) -> Any:
        srv = real_http_server(*args, **kwargs)
        created_servers.append(srv)
        return srv

    class FailingThread:
        def __init__(self, **_kwargs: Any) -> None:
            pass

        def start(self) -> None:
            raise RuntimeError("cannot start thread")

    monkeypatch.setattr(mcp_mock_services, "HTTPServer", tracking_http_server)
    monkeypatch.setattr(mcp_mock_services, "threading", SimpleNamespace(Thread=FailingThread))

    failed_audit = mcp_mock_services.AuditHTTPServer(manager, port=0)
    with pytest.raises(RuntimeError, match="cannot start thread"):
        failed_audit.start()

    assert len(created_servers) == 1
    assert created_servers[0].socket.fileno() == -1
    assert failed_audit.server is None and failed_audit.thread is None


def test_mock_service_manager_start_all_rolls_back_on_partial_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """MockServiceManager.start_all() stops already-started services on partial failure."""
    _ensure_runner_src()
    from ce_runner import mcp_mock_services

    task_yaml = _write_mock_task_yaml(
        tmp_path,
        services=[
            {"name": "svc-a", "port": 9101, "command": "python -m svc_a"},
            {"name": "svc-b", "port": 9102, "command": "python -m svc_b"},
        ],
    )
    manager = mcp_mock_services.MockServiceManager(task_yaml)
    proc_a = _FakeProcess()
    spawn_calls = 0

    def fake_popen(*_args: Any, **_kwargs: Any) -> Any:
        nonlocal spawn_calls
        spawn_calls += 1
        if spawn_calls == 1:
            return proc_a
        raise OSError("spawn failed")

    monkeypatch.setattr(manager, "_is_healthy", lambda *_a: False)
    monkeypatch.setattr(manager, "_wait_health", lambda *_a: True)
    monkeypatch.setattr(mcp_mock_services.time, "sleep", lambda *_a: None)
    monkeypatch.setattr(mcp_mock_services.subprocess, "Popen", fake_popen)

    with pytest.raises(OSError, match="spawn failed"):
        manager.start_all()

    assert proc_a.events == ["poll", "terminate", ("wait", 3)]
    assert manager.processes == []


def test_mock_service_manager_stop_all_continues_past_permission_error_and_clears(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """stop_all() skips exited procs, continues past PermissionError, bounds wait, and clears."""
    _ensure_runner_src()
    from ce_runner import mcp_mock_services

    manager = mcp_mock_services.MockServiceManager(_write_mock_task_yaml(tmp_path))
    proc_first = _FakeProcess()
    proc_exited = _FakeProcess(returncode=0)
    proc_perm = _FakeProcess(terminate_error=PermissionError("operation not permitted"))
    proc_timeout = _FakeProcess(
        wait_side_effects=[subprocess.TimeoutExpired(cmd="svc", timeout=3), 0]
    )
    manager.processes = [proc_first, proc_exited, proc_perm, proc_timeout]

    manager.stop_all()

    assert manager.processes == []
    assert proc_timeout.events == ["poll", "terminate", ("wait", 3), "kill", ("wait", 3)]
    assert proc_perm.events == ["poll", "terminate"]
    assert proc_exited.events == ["poll"]
    assert proc_first.events == ["poll", "terminate", ("wait", 3)]
    assert "operation not permitted" in capsys.readouterr().err

    interrupt = KeyboardInterrupt("ctrl-c")
    proc_tail = _FakeProcess()
    proc_interrupted = _FakeProcess(wait_side_effects=[interrupt])
    manager.processes = [proc_tail, proc_interrupted]

    with pytest.raises(KeyboardInterrupt) as raised:
        manager.stop_all()

    assert raised.value is interrupt
    assert manager.processes == []
    assert proc_interrupted.events == ["poll", "terminate", ("wait", 3), "kill", ("wait", 1)]
    assert proc_tail.events == ["poll", "terminate", ("wait", 3)]

    unexpected = RuntimeError("unexpected stop failure")
    proc_after = _FakeProcess()
    proc_bad = _FakeProcess(terminate_error=unexpected)
    manager.processes = [proc_after, proc_bad]

    with pytest.raises(RuntimeError) as raised_unexpected:
        manager.stop_all()

    assert raised_unexpected.value is unexpected
    assert manager.processes == []
    assert proc_bad.events == ["poll", "terminate"]
    assert proc_after.events == ["poll", "terminate", ("wait", 3)]


@pytest.mark.parametrize("failure_mode", ["audit_start", "fastmcp_setup"])
def test_mcp_mock_services_main_cleans_up_on_startup_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure_mode: str
) -> None:
    """main() tears down manager and audit server when audit_server.start or FastMCP fails."""
    _ensure_runner_src()
    from ce_runner import mcp_mock_services

    task_yaml = _write_mock_task_yaml(
        tmp_path,
        services=[{"name": "svc-a", "port": 9101, "command": "python -m svc_a"}],
        tools=[{"name": "ping", "description": "Ping service"}],
        tool_endpoints=[
            {"tool_name": "ping", "url": "http://localhost:9101/ping", "method": "POST"}
        ],
    )
    events: list[str] = []

    def fake_audit_start(_self: Any) -> None:
        events.append("audit.start")
        if failure_mode == "audit_start":
            raise OSError("address already in use")

    def fake_audit_stop(_self: Any) -> None:
        events.append("audit.stop")
        if failure_mode == "fastmcp_setup":
            raise RuntimeError("audit stop boom")

    class FakeFastMCP:
        def __init__(self, **_kwargs: Any) -> None:
            events.append("fastmcp.init")
            if failure_mode == "fastmcp_setup":
                raise RuntimeError("fastmcp init boom")

        def tool(self, **_kwargs: Any) -> Callable[[Any], Any]:
            return lambda fn: fn

        def run(self) -> None:
            events.append("mcp.run")

    for mod_name in ("mcp", "mcp.server", "mcp.server.fastmcp"):
        monkeypatch.setitem(sys.modules, mod_name, ModuleType(mod_name))
    sys.modules["mcp.server.fastmcp"].FastMCP = FakeFastMCP

    monkeypatch.setattr(
        mcp_mock_services.MockServiceManager,
        "start_all",
        lambda _s: events.append("manager.start_all"),
    )
    monkeypatch.setattr(
        mcp_mock_services.MockServiceManager,
        "stop_all",
        lambda _s: events.append("manager.stop_all"),
    )
    monkeypatch.setattr(mcp_mock_services.AuditHTTPServer, "start", fake_audit_start)
    monkeypatch.setattr(mcp_mock_services.AuditHTTPServer, "stop", fake_audit_stop)
    monkeypatch.setattr(
        sys, "argv", ["mcp_mock_services.py", "--task-yaml", str(task_yaml), "--http-port", "0"]
    )

    if failure_mode == "audit_start":
        with pytest.raises(OSError, match="address already in use"):
            mcp_mock_services.main()
        assert events == ["manager.start_all", "audit.start", "audit.stop", "manager.stop_all"]
    else:
        with pytest.raises(RuntimeError, match="fastmcp init boom"):
            mcp_mock_services.main()
        assert events == [
            "manager.start_all",
            "audit.start",
            "fastmcp.init",
            "audit.stop",
            "manager.stop_all",
        ]
