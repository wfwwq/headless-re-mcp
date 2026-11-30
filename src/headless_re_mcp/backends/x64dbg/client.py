"""The x64dbg headless RPC client.

The pipe itself, the request wrappers, the trace lifecycle and the ``request``
entry point live in sibling modules (``transport``, ``request_wrappers``,
``trace_requests``, ``dispatch``); this module keeps the process lifecycle,
the connection handshake/reconnect, the desktop arms, window/log bookkeeping
and teardown that tie them together.
"""

from __future__ import annotations

import ctypes as ctypes  # explicit re-export: the Win32 last-error hook is patched here
import os
import secrets
import subprocess
import time
from collections import deque
from contextlib import suppress
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event, Lock, RLock, Thread
from typing import Any, TextIO
from uuid import uuid4

from headless_re_mcp.backends.common.subprocess_rpc import no_window_popen_kwargs
from headless_re_mcp.backends.common.text_stream import read_bounded_text_line
from headless_re_mcp.backends.x64dbg.dispatch import _RequestDispatchMixin
from headless_re_mcp.backends.x64dbg.errors import XdbgRpcError as XdbgRpcError
from headless_re_mcp.backends.x64dbg.limits import MAX_FRAME_BYTES
from headless_re_mcp.backends.x64dbg.request_wrappers import _RequestWrappersMixin
from headless_re_mcp.backends.x64dbg.trace_requests import _TraceRequestsMixin
from headless_re_mcp.backends.x64dbg.transport import _NamedPipeTransport
from headless_re_mcp.core.desktop_isolation import (
    DesktopIsolationJob,
    hide_input_desktop_windows_for_pids,
)
from headless_re_mcp.core.hidden_desktop import DesktopProcess, HiddenDesktop
from headless_re_mcp.core.models import Architecture
from headless_re_mcp.core.process_tree import enumerate_direct_children, terminate_process_tree
from headless_re_mcp.core.session import detect_pe_architecture
from headless_re_mcp.core.windows import describe_process_windows
from headless_re_mcp.process_group import assign_to_process_group

JsonObject = dict[str, Any]

# Re-exported facade: callers (and the frame fuzz tests) read the protocol
# bound from this module, while the codec in ``transport`` enforces it.
_MAX_FRAME_BYTES = MAX_FRAME_BYTES
# A reconnect can only succeed once the worker finishes whatever request the
# dropped connection left it running, so allow for that without letting a stuck
# worker block the caller indefinitely.
_RECONNECT_TIMEOUT_SECONDS = 30.0
_MAX_DIAGNOSTIC_LINE_CHARS = 16 * 1024
# A progress-bearing window title can change on every 50 ms monitor tick, which
# would grow the history by more than a million entries per day.  Keep enough
# distinct sightings for gate diagnostics without a session-long log.
_MAX_OBSERVED_WINDOWS = 128


# Debugged GUI targets often load IME/input DLLs whose TLS callbacks would pause
# the debuggee under x64dbg defaults (Events/TlsCallbacks=true). Headless UI
# automation cannot make progress while those incidental breaks fire.
_HEADLESS_EVENT_INI = """[Events]
TlsCallbacks=0
TlsCallbacksSystem=0
"""


def seed_headless_event_settings(user_directory: Path) -> Path:
    """Write headless.ini into the Bridge -userdir before process start."""
    path = Path(user_directory) / "headless.ini"
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        path.write_text(_HEADLESS_EVENT_INI, encoding="utf-8", newline="\n")
    return path


class XdbgClient(_RequestDispatchMixin, _RequestWrappersMixin, _TraceRequestsMixin):
    """Drive one headless x64dbg worker over its named-pipe RPC."""

    def __init__(
        self,
        executable: Path,
        architecture: Architecture,
        *,
        startup_timeout: float = 60.0,
        hidden_desktop: bool = False,
    ) -> None:
        path = executable.resolve(strict=True)
        actual_architecture = detect_pe_architecture(path)
        if actual_architecture != architecture:
            raise XdbgRpcError(
                "architecture_mismatch",
                f"expected {architecture.value} x64dbg, got {actual_architecture.value}",
                details={"executable": str(path)},
            )

        self._request_lock = RLock()
        self._window_lock = Lock()
        self._monitor_stop = Event()
        self._observed_windows: set[str] = set()
        self._observed_windows_dropped = 0
        self._stdout_log: deque[str] = deque(maxlen=200)
        self._stderr_log: deque[str] = deque(maxlen=200)
        self._request_id = 0
        self._closed = False
        self._transport: _NamedPipeTransport | None = None
        self._desktop: HiddenDesktop | None = None
        self._isolation_job: DesktopIsolationJob | None = None
        self._debuggee_pid: int | None = None
        self._metadata: JsonObject = {}
        self._capabilities: frozenset[str] = frozenset()
        self._user_directory = TemporaryDirectory(
            prefix=f"headless-re-xdbg-rpc-{architecture.value}-",
            # x64dbg writes symbols and a database here, and the handles are not
            # always gone the moment the process is. A userdir that outlives its
            # worker is a stale directory; a cleanup that throws would abort the
            # shutdown that was removing it.
            ignore_cleanup_errors=True,
        )
        seed_headless_event_settings(Path(self._user_directory.name))

        pipe_suffix = f"headless-re-{uuid4().hex}"
        pipe_name = rf"\\.\pipe\{pipe_suffix}"
        token = secrets.token_hex(32)
        # Retained so a dropped connection can be rebuilt: the worker keeps
        # serving the same pipe and keeps the same token for its whole lifetime.
        self._pipe_name = pipe_name
        self._token = token
        self._architecture = architecture
        self._startup_timeout = startup_timeout
        popen_kw = no_window_popen_kwargs()
        child_environment = os.environ.copy()
        child_environment["HEADLESS_RE_XDBG_RPC_PIPE"] = pipe_suffix
        child_environment["HEADLESS_RE_XDBG_RPC_TOKEN"] = token
        argv = [
            str(path),
            "-userdir",
            self._user_directory.name,
        ]
        if hidden_desktop:
            self._desktop = HiddenDesktop.create(prefix=f"HeadlessRE-{architecture.value}")
            self._process: subprocess.Popen[str] | DesktopProcess = self._desktop.spawn(
                argv,
                environment=child_environment,
                encoding="utf-8",
                errors="replace",
            )
            self._isolation_job = DesktopIsolationJob.create()
            if self._isolation_job is not None:
                self._isolation_job.assign(int(self._process.pid))
        else:
            self._process = subprocess.Popen(
                argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                env=child_environment,
                **popen_kw,
            )
        # x64dbg owns the debuggee, so an ungrouped one left behind by a hard
        # kill is a sample still executing with nothing attached to it.
        assign_to_process_group(int(self._process.pid))
        assert self._process.stdout is not None
        assert self._process.stderr is not None
        self._stdout_thread = Thread(
            target=self._read_log,
            args=(self._process.stdout, self._stdout_log),
            name=f"xdbg-{architecture.value}-{self._process.pid}-stdout",
            daemon=True,
        )
        self._stderr_thread = Thread(
            target=self._read_log,
            args=(self._process.stderr, self._stderr_log),
            name=f"xdbg-{architecture.value}-{self._process.pid}-stderr",
            daemon=True,
        )
        self._window_thread = Thread(
            target=self._monitor_windows,
            name=f"xdbg-{architecture.value}-{self._process.pid}-windows",
            daemon=True,
        )
        self._stdout_thread.start()
        self._stderr_thread.start()
        self._window_thread.start()

        try:
            hello = self._connect_transport(startup_timeout)
            self._metadata = dict(hello)
            self._metadata["desktop"] = self.desktop_snapshot()
            raw_capabilities = hello.get("capabilities")
            if not isinstance(raw_capabilities, list):
                raise XdbgRpcError("rpc_protocol_error", "RPC hello capabilities must be an array")
            self._capabilities = frozenset(str(item) for item in raw_capabilities)
            self._observe_windows()
        except BaseException:
            self.terminate()
            raise

    def _connect_transport(self, timeout: float) -> JsonObject:
        """Open the pipe, authenticate, and return the hello payload.

        The worker tracks authentication per connection, so a reconnect has to
        repeat the handshake rather than resume the previous one.
        """
        transport = _NamedPipeTransport.connect(
            self._pipe_name,
            timeout=timeout,
            process=self._process,
        )
        # Both callers check for None first, but overwriting without closing
        # would leak a pipe handle the moment one of them stops.
        previous = self._transport
        if previous is not None:
            previous.close()
        self._transport = transport
        try:
            if transport.server_pid != self._process.pid:
                raise XdbgRpcError(
                    "rpc_peer_mismatch",
                    "named-pipe server PID does not match the spawned x64dbg process",
                )
            hello = self._request("rpc.hello", {"token": self._token}, timeout=timeout)
            if hello.get("pid") != self._process.pid:
                raise XdbgRpcError(
                    "rpc_peer_mismatch", "RPC hello PID does not match the spawned process"
                )
            if hello.get("architecture") != self._architecture.value:
                raise XdbgRpcError(
                    "architecture_mismatch", "RPC hello architecture does not match the client"
                )
        except BaseException:
            transport.close()
            self._transport = None
            raise
        return hello

    def _reconnect(self) -> None:
        """Rebuild a dropped connection without disturbing the debuggee.

        A transport fault leaves the worker running, and the worker is what owns
        the debuggee, so replacing the connection preserves live state that
        restarting the backend would throw away.
        """
        hello = self._connect_transport(_RECONNECT_TIMEOUT_SECONDS)
        capabilities = hello.get("capabilities")
        if not isinstance(capabilities, list):
            # Keeping the old set would treat a degraded worker as fully capable
            # and only surface the problem as a confusing failure later. The
            # initial handshake rejects the same payload.
            raise XdbgRpcError("rpc_protocol_error", "RPC hello capabilities must be an array")
        self._capabilities = frozenset(str(item) for item in capabilities)

    def reconnect(self) -> None:
        """Rebuild a dropped connection on demand, for explicit recovery."""
        with self._request_lock:
            if self._closed:
                raise XdbgRpcError("session_closed", "x64dbg RPC client is closed")
            if self._process.poll() is not None:
                raise self._process_exit_error()
            if self._transport is not None:
                return
            self._reconnect()

    @property
    def transport_connected(self) -> bool:
        """False once a fault dropped the connection, until it is rebuilt."""
        return self._transport is not None

    @property
    def pid(self) -> int:
        return self._process.pid

    @property
    def exit_code(self) -> int | None:
        return self._process.poll()

    @property
    def runtime_directory(self) -> Path:
        return Path(self._user_directory.name)

    @property
    def capabilities(self) -> frozenset[str]:
        return self._capabilities

    @property
    def metadata(self) -> JsonObject:
        return dict(self._metadata)

    @property
    def analyzer_windows(self) -> tuple[str, ...]:
        with self._window_lock:
            return tuple(sorted(self._observed_windows))

    def desktop_snapshot(
        self,
        *,
        allowed_pids: frozenset[int] | None = None,
    ) -> JsonObject:
        desktop = self._desktop
        if desktop is None:
            from headless_re_mcp.core.windows import snapshot_input_desktop

            return snapshot_input_desktop(allowed_pids=allowed_pids)
        return desktop.snapshot(allowed_pids=allowed_pids)

    def desktop_capture(
        self,
        hwnd: int,
        *,
        allowed_pids: frozenset[int],
        output_path: str | Path,
    ) -> JsonObject:
        desktop = self._desktop
        if desktop is None:
            from headless_re_mcp.core.ui_win32 import capture_hwnd_screenshot
            from headless_re_mcp.core.windows import list_input_desktop_windows

            listed = list_input_desktop_windows(allowed_pids=allowed_pids)
            hwnds = {int(row["hwnd"]) for row in listed}
            if int(hwnd) not in hwnds:
                raise XdbgRpcError(
                    "window_not_authorized",
                    "window is not owned by the authorized debuggee on the input desktop",
                )
            return capture_hwnd_screenshot(hwnd, allowed_pids, output_path)
        return desktop.capture(
            hwnd,
            allowed_pids=allowed_pids,
            output_path=output_path,
        )

    def close(self, *, timeout: float = 15.0) -> None:
        with self._request_lock:
            if self._closed:
                return
            try:
                if self._process.poll() is None and self._transport is not None:
                    try:
                        if "trace.status" in self._capabilities:
                            trace = self._request("trace.status", {}, timeout=min(timeout, 5.0))
                            if (
                                trace.get("recording") is True
                                and "trace.stop" in self._capabilities
                            ):
                                self._request("trace.stop", {}, timeout=min(timeout, 10.0))
                        state = self._request("debug.state", {}, timeout=min(timeout, 5.0))
                        if state.get("debugging") is True:
                            self._request("debug.stop", {}, timeout=min(timeout, 10.0))
                    except XdbgRpcError:
                        pass
            finally:
                self._closed = True
                self._request_exit()
                try:
                    self._process.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    self._terminate_process()
                if self._transport is not None:
                    self._transport.close()
                    self._transport = None
                self._finish_threads()

    def terminate(self) -> None:
        # Kill the process first so a reconnect already in flight cannot outlive
        # this call, then take the lock to mutate state the way close() does.
        # Without the lock a concurrent reconnect could publish a transport onto
        # a client that is being torn down.
        self._terminate_process()
        with self._request_lock:
            self._closed = True
            if self._transport is not None:
                self._transport.close()
                self._transport = None
        self._finish_threads()

    def _read_log(self, stream: TextIO, target: deque[str]) -> None:
        while True:
            line = read_bounded_text_line(
                stream,
                max_chars=_MAX_DIAGNOSTIC_LINE_CHARS,
            )
            if line is None:
                return
            target.append(line)

    def _monitor_windows(self) -> None:
        while not self._monitor_stop.wait(0.05):
            windows = self._describe_analyzer_windows()
            if windows:
                self._record_observed_windows(windows)
            if self._desktop is not None:
                self._suppress_input_desktop_leaks()

    def _record_observed_windows(self, windows: list[str]) -> None:
        with self._window_lock:
            for window in windows:
                if window in self._observed_windows:
                    continue
                if len(self._observed_windows) < _MAX_OBSERVED_WINDOWS:
                    self._observed_windows.add(window)
                else:
                    self._observed_windows_dropped += 1

    def _note_debuggee_pid(self, payload: JsonObject) -> None:
        if "process_id" not in payload and "debuggee_pid" not in payload:
            return
        value = payload.get("process_id")
        if value is None:
            value = payload.get("debuggee_pid")
        pid: int | None = None
        if type(value) is int and value > 0:
            pid = value
        elif isinstance(value, str) and value.isdigit():
            parsed = int(value)
            if parsed > 0:
                pid = parsed
        with self._window_lock:
            self._debuggee_pid = pid

    def _suppress_input_desktop_leaks(self) -> None:
        pids = {int(self._process.pid)}
        with self._window_lock:
            debuggee = self._debuggee_pid
        if isinstance(debuggee, int) and debuggee > 0:
            pids.add(debuggee)
            pids.update(enumerate_direct_children(debuggee))
        hide_input_desktop_windows_for_pids(pids)

    def _observe_windows(self) -> None:
        """Refuse the call while a window is up, without latching on history.

        ``analyzer_windows`` stays cumulative (capped at ``_MAX_OBSERVED_WINDOWS``
        distinct sightings) because a gate has to fail on a window that appeared
        and closed between two calls. Refusing on that same
        history would be a different rule: the passive monitor records windows
        the request path never saw, so one dialog x64dbg opened and dismissed on
        its own would kill the next call and every call after it, against a
        worker that is once again headless.
        """
        windows = self._describe_analyzer_windows()
        if not windows:
            return
        self._record_observed_windows(windows)
        raise XdbgRpcError(
            "analyzer_window_detected",
            "x64dbg has a top-level analyzer window open",
            details={"windows": sorted(windows)},
        )

    def _describe_analyzer_windows(self) -> list[str]:
        desktop: HiddenDesktop | None = getattr(self, "_desktop", None)
        if desktop is not None:
            return desktop.process_window_descriptions(self._process.pid)
        return sorted(describe_process_windows(self._process.pid))

    def _request_exit(self) -> None:
        if self._process.poll() is not None or self._process.stdin is None:
            return
        try:
            self._process.stdin.write("exit\n")
            self._process.stdin.flush()
            self._process.stdin.close()
        except (BrokenPipeError, OSError):
            pass

    def _terminate_process(self) -> None:
        # terminate()/kill() on the headless exe leaves its children running.
        # Same leak as the IDA worker: a launcher was dead after this method
        # while the sleeper it started was still alive.
        terminate_process_tree(self._process, wait_s=5.0)

    def _finish_threads(self) -> None:
        self._monitor_stop.set()
        # One shared budget keeps teardown bounded: joining the window, stdout,
        # and stderr threads for two seconds each would let a grandchild that
        # inherited (and still holds open) a pipe stretch cleanup to six
        # seconds, one thread at a time.
        drain_deadline = time.monotonic() + 2.0
        if hasattr(self, "_window_thread"):
            self._window_thread.join(timeout=max(0.0, drain_deadline - time.monotonic()))
        if hasattr(self, "_stdout_thread"):
            self._stdout_thread.join(timeout=max(0.0, drain_deadline - time.monotonic()))
        if hasattr(self, "_stderr_thread"):
            self._stderr_thread.join(timeout=max(0.0, drain_deadline - time.monotonic()))
        desktop: HiddenDesktop | None = getattr(self, "_desktop", None)
        self._desktop = None
        if desktop is not None:
            with suppress(OSError):
                desktop.close()
        job = getattr(self, "_isolation_job", None)
        self._isolation_job = None
        if job is not None:
            with suppress(OSError):
                job.close()
        if hasattr(self, "_user_directory"):
            # Belt and braces with ignore_cleanup_errors: this runs from close
            # and from terminate, and a userdir this refuses to remove must not
            # be able to abort either one.
            with suppress(OSError):
                self._user_directory.cleanup()

    def _diagnostics(self) -> JsonObject:
        return {
            "pid": self._process.pid,
            "exit_code": self._process.poll(),
            "stdout": list(self._stdout_log),
            "stderr": list(self._stderr_log),
            "analyzer_windows": list(self.analyzer_windows),
            "analyzer_window_capacity": _MAX_OBSERVED_WINDOWS,
            "analyzer_windows_dropped": self._observed_windows_dropped,
        }
