"""Stdlib Unix socket client for the agent-sec daemon."""

import socket
import time
from pathlib import Path
from typing import Any

from agent_sec_cli.correlation_context import (
    clean_correlation_value,
    get_invocation_id,
)
from agent_sec_cli.daemon.errors import (
    DaemonClientTimeoutError,
    DaemonProtocolError,
    DaemonTransportError,
)
from agent_sec_cli.daemon.protocol import (
    DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_TIMEOUT_MS,
    MAX_TIMEOUT_MS,
    DaemonRequest,
    DaemonResponse,
    parse_response_line,
    serialize_request,
    validate_positive_int,
)
from agent_sec_cli.daemon.runtime import resolve_socket_path


class DaemonClient:
    """Synchronous Unix socket daemon client."""

    def __init__(
        self,
        socket_path: str | Path | None = None,
        timeout_ms: int = DEFAULT_TIMEOUT_MS,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    ) -> None:
        self.socket_path = resolve_socket_path(socket_path)
        self.timeout_ms = _validate_client_timeout_ms(timeout_ms)
        self.max_response_bytes = validate_positive_int(
            "max_response_bytes",
            max_response_bytes,
        )

    def call(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        trace_context: dict[str, Any],
        timeout_ms: int | None = None,
        caller: str | None = None,
    ) -> DaemonResponse:
        """Send one request and return the daemon response.

        Callers must pass *trace_context* explicitly. Pass an empty dict
        ``{}`` when no caller correlation fields should be forwarded.
        """
        effective_timeout_ms = (
            self.timeout_ms
            if timeout_ms is None
            else _validate_client_timeout_ms(timeout_ms)
        )
        request = DaemonRequest(
            method=method,
            params={} if params is None else params,
            trace_context=_trace_context_with_fallback_trace_id(trace_context),
            caller=caller,
            timeout_ms=effective_timeout_ms,
        )
        return self._send_request(request, effective_timeout_ms)

    def _send_request(
        self,
        request: DaemonRequest,
        timeout_ms: int,
    ) -> DaemonResponse:
        deadline = time.monotonic() + (timeout_ms / 1000)
        payload = serialize_request(request)
        try:
            with socket.socket(
                socket.AF_UNIX,
                socket.SOCK_STREAM,
            ) as client_socket:
                client_socket.settimeout(_remaining_timeout(deadline))
                client_socket.connect(str(self.socket_path))
                client_socket.settimeout(_remaining_timeout(deadline))
                client_socket.sendall(payload)
                response_line = self._read_response_line(
                    client_socket,
                    deadline=deadline,
                )
        except socket.timeout as exc:
            raise DaemonClientTimeoutError("daemon request timed out") from exc
        except OSError as exc:
            raise DaemonTransportError(f"daemon is unavailable: {exc}") from exc

        try:
            return parse_response_line(
                response_line,
                max_response_bytes=self.max_response_bytes,
            )
        except Exception as exc:
            raise DaemonProtocolError("daemon returned an invalid response") from exc

    def _read_response_line(
        self,
        client_socket: socket.socket,
        deadline: float | None = None,
    ) -> bytes:
        chunks: list[bytes] = []
        total_bytes = 0

        while True:
            if deadline is not None:
                client_socket.settimeout(_remaining_timeout(deadline))
            chunk = client_socket.recv(4096)
            if not chunk:
                break

            chunks.append(chunk)
            total_bytes += len(chunk)
            if total_bytes > self.max_response_bytes:
                raise DaemonProtocolError("daemon response exceeds byte limit")
            if b"\n" in chunk:
                break

        if not chunks:
            raise DaemonTransportError("daemon returned an empty response")

        raw_response = b"".join(chunks)
        response_line, separator, _remaining = raw_response.partition(b"\n")
        if not separator:
            raise DaemonProtocolError("daemon returned an incomplete response")
        return response_line


def _remaining_timeout(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise DaemonClientTimeoutError("daemon request timed out")
    return remaining


def _validate_client_timeout_ms(timeout_ms: int) -> int:
    validate_positive_int("timeout_ms", timeout_ms)
    if timeout_ms > MAX_TIMEOUT_MS:
        raise ValueError(f"timeout_ms must not exceed {MAX_TIMEOUT_MS}")
    return timeout_ms


def daemon_health_reachable(socket_path: Path, timeout_ms: int = 250) -> bool:
    """Return whether daemon.health can be reached at a socket path."""
    try:
        response = DaemonClient(socket_path=socket_path, timeout_ms=timeout_ms).call(
            "daemon.health",
            timeout_ms=timeout_ms,
            trace_context={},
        )
    except (DaemonProtocolError, DaemonTransportError):
        return False
    return response.ok


def _trace_context_with_fallback_trace_id(
    trace_context: dict[str, Any],
) -> dict[str, Any]:
    payload = dict(trace_context)
    trace_id = clean_correlation_value("trace_id", payload.get("trace_id"))
    if trace_id is None:
        trace_id = clean_correlation_value("trace_id", payload.get("traceId"))
    if trace_id is None:
        payload["trace_id"] = get_invocation_id()
    else:
        payload["trace_id"] = trace_id
    return payload
