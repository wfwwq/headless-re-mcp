"""Named-pipe transport and the ``u32le length || JSON`` frame codec.

Split out of client.py. Everything Win32 stayed byte-for-byte in
``_NamedPipeTransport``; the client owns the connection lifecycle (handshake,
reconnect, teardown) and drives this object. The framing helpers are the
encode/decode half of the exchange that used to be inlined in ``_request``, so
the error codes and messages they raise are the ones callers already see.
"""

from __future__ import annotations

import ctypes
import json
import os
import subprocess
import time
from typing import TYPE_CHECKING, Any

from headless_re_mcp.backends.x64dbg.errors import XdbgRpcError
from headless_re_mcp.backends.x64dbg.limits import MAX_FRAME_BYTES

if TYPE_CHECKING:
    from headless_re_mcp.core.hidden_desktop import DesktopProcess

JsonObject = dict[str, Any]

_MAX_FRAME_BYTES = MAX_FRAME_BYTES


class _Overlapped(ctypes.Structure):
    _fields_ = [
        ("Internal", ctypes.c_size_t),
        ("InternalHigh", ctypes.c_size_t),
        ("Offset", ctypes.c_ulong),
        ("OffsetHigh", ctypes.c_ulong),
        ("hEvent", ctypes.c_void_p),
    ]


class _NamedPipeTransport:
    _GENERIC_READ = 0x80000000
    _GENERIC_WRITE = 0x40000000
    _OPEN_EXISTING = 3
    _FILE_FLAG_OVERLAPPED = 0x40000000
    _SECURITY_SQOS_PRESENT = 0x00100000
    _SECURITY_IDENTIFICATION = 0x00010000
    _ERROR_FILE_NOT_FOUND = 2
    _ERROR_PIPE_BUSY = 231
    _ERROR_IO_PENDING = 997
    _ERROR_OPERATION_ABORTED = 995
    _WAIT_OBJECT_0 = 0
    _WAIT_TIMEOUT = 258
    # CancelIoEx is best-effort. Waiting forever after it failed held the
    # request lock for the rest of the process life. Two seconds is enough for
    # a healthy cancel to signal and short enough that a wedged driver cannot
    # pin the client.
    _CANCEL_WAIT_MS = 2_000
    _INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

    def __init__(self, handle: int, pipe_name: str) -> None:
        self._kernel32 = ctypes.WinDLL(  # type: ignore[attr-defined,unused-ignore]
            "kernel32", use_last_error=True
        )
        self._configure_api()
        self._handle = handle
        self._pipe_name = pipe_name
        self._event = self._kernel32.CreateEventW(None, True, False, None)
        if not self._event:
            error = ctypes.get_last_error()  # type: ignore[attr-defined,unused-ignore]
            self._kernel32.CloseHandle(self._handle)
            raise OSError(error, "CreateEventW failed")
        self._closed = False

    @classmethod
    def connect(
        cls,
        pipe_name: str,
        *,
        timeout: float,
        process: subprocess.Popen[str] | DesktopProcess,
    ) -> _NamedPipeTransport:
        if os.name != "nt":
            raise XdbgRpcError(
                "unsupported_on_platform",
                "x64dbg RPC requires Windows",
            )
        kernel32 = ctypes.WinDLL(  # type: ignore[attr-defined,unused-ignore]
            "kernel32", use_last_error=True
        )
        kernel32.WaitNamedPipeW.argtypes = [ctypes.c_wchar_p, ctypes.c_ulong]
        kernel32.WaitNamedPipeW.restype = ctypes.c_int
        kernel32.CreateFileW.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_ulong,
            ctypes.c_ulong,
            ctypes.c_void_p,
            ctypes.c_ulong,
            ctypes.c_ulong,
            ctypes.c_void_p,
        ]
        kernel32.CreateFileW.restype = ctypes.c_void_p

        deadline = time.monotonic() + timeout
        while True:
            if process.poll() is not None:
                raise XdbgRpcError(
                    "worker_exited",
                    f"x64dbg exited before RPC connected with code {process.returncode}",
                )
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise XdbgRpcError(
                    "rpc_startup_timeout",
                    f"x64dbg RPC pipe was unavailable after {timeout:g} seconds",
                    retryable=True,
                )
            wait_ms = max(1, min(50, int(remaining * 1000)))
            if not kernel32.WaitNamedPipeW(pipe_name, wait_ms):
                error = ctypes.get_last_error()  # type: ignore[attr-defined,unused-ignore]
                if error in {cls._ERROR_FILE_NOT_FOUND, cls._ERROR_PIPE_BUSY}:
                    time.sleep(min(0.05, remaining))
                    continue
                raise OSError(error, f"WaitNamedPipeW failed for {pipe_name}")

            flags = (
                cls._FILE_FLAG_OVERLAPPED
                | cls._SECURITY_SQOS_PRESENT
                | cls._SECURITY_IDENTIFICATION
            )
            handle = kernel32.CreateFileW(
                pipe_name,
                cls._GENERIC_READ | cls._GENERIC_WRITE,
                0,
                None,
                cls._OPEN_EXISTING,
                flags,
                None,
            )
            if handle != cls._INVALID_HANDLE_VALUE:
                return cls(int(handle), pipe_name)
            error = ctypes.get_last_error()  # type: ignore[attr-defined,unused-ignore]
            if error in {cls._ERROR_FILE_NOT_FOUND, cls._ERROR_PIPE_BUSY}:
                continue
            raise OSError(error, f"CreateFileW failed for {pipe_name}")

    @property
    def server_pid(self) -> int:
        pid = ctypes.c_ulong()
        if not self._kernel32.GetNamedPipeServerProcessId(self._handle, ctypes.byref(pid)):
            error = ctypes.get_last_error()  # type: ignore[attr-defined,unused-ignore]
            raise OSError(error, "GetNamedPipeServerProcessId failed")
        return int(pid.value)

    def write_all(self, data: bytes, *, timeout: float) -> None:
        offset = 0
        deadline = time.monotonic() + timeout
        while offset < len(data):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("named-pipe write timed out")
            written = self._write_once(data[offset:], remaining)
            if written <= 0:
                raise BrokenPipeError("named-pipe write returned no bytes")
            offset += written

    def read_exact(self, size: int, *, timeout: float) -> bytes:
        result = bytearray(size)
        offset = 0
        deadline = time.monotonic() + timeout
        while offset < size:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("named-pipe read timed out")
            chunk = self._read_once(size - offset, remaining)
            if not chunk:
                raise BrokenPipeError("named-pipe peer closed")
            result[offset : offset + len(chunk)] = chunk
            offset += len(chunk)
        return bytes(result)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._kernel32.CancelIoEx(self._handle, None)
        self._kernel32.CloseHandle(self._event)
        self._kernel32.CloseHandle(self._handle)

    def _read_once(self, size: int, timeout: float) -> bytes:
        buffer = ctypes.create_string_buffer(size)
        transferred = self._run_io(
            self._kernel32.ReadFile,
            buffer,
            size,
            timeout,
        )
        return buffer.raw[:transferred]

    def _write_once(self, data: bytes, timeout: float) -> int:
        buffer = ctypes.create_string_buffer(data)
        return self._run_io(
            self._kernel32.WriteFile,
            buffer,
            len(data),
            timeout,
        )

    def _run_io(
        self,
        operation: Any,
        buffer: ctypes.Array[ctypes.c_char],
        size: int,
        timeout: float,
    ) -> int:
        if self._closed:
            raise BrokenPipeError("named-pipe transport is closed")
        self._kernel32.ResetEvent(self._event)
        overlapped = _Overlapped()
        overlapped.hEvent = self._event
        transferred = ctypes.c_ulong()
        if operation(
            self._handle,
            buffer,
            size,
            ctypes.byref(transferred),
            ctypes.byref(overlapped),
        ):
            return int(transferred.value)

        error = ctypes.get_last_error()  # type: ignore[attr-defined,unused-ignore]
        if error != self._ERROR_IO_PENDING:
            raise OSError(error, "named-pipe I/O failed")
        wait_ms = max(1, min(0xFFFFFFFE, int(timeout * 1000)))
        wait_result = self._kernel32.WaitForSingleObject(self._event, wait_ms)
        if wait_result == self._WAIT_TIMEOUT:
            self._kernel32.CancelIoEx(self._handle, ctypes.byref(overlapped))
            cancel_ms = max(1, min(0xFFFFFFFE, int(self._CANCEL_WAIT_MS)))
            self._kernel32.WaitForSingleObject(self._event, cancel_ms)
            raise TimeoutError("named-pipe I/O timed out")
        if wait_result != self._WAIT_OBJECT_0:
            error = ctypes.get_last_error()  # type: ignore[attr-defined,unused-ignore]
            raise OSError(error, "WaitForSingleObject failed")
        if not self._kernel32.GetOverlappedResult(
            self._handle, ctypes.byref(overlapped), ctypes.byref(transferred), False
        ):
            error = ctypes.get_last_error()  # type: ignore[attr-defined,unused-ignore]
            if error == self._ERROR_OPERATION_ABORTED:
                raise TimeoutError("named-pipe I/O was cancelled")
            raise OSError(error, "GetOverlappedResult failed")
        return int(transferred.value)

    def _configure_api(self) -> None:
        kernel32 = self._kernel32
        kernel32.CreateEventW.argtypes = [
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_wchar_p,
        ]
        kernel32.CreateEventW.restype = ctypes.c_void_p
        kernel32.ReadFile.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_ulong,
            ctypes.POINTER(ctypes.c_ulong),
            ctypes.POINTER(_Overlapped),
        ]
        kernel32.ReadFile.restype = ctypes.c_int
        kernel32.WriteFile.argtypes = kernel32.ReadFile.argtypes
        kernel32.WriteFile.restype = ctypes.c_int
        kernel32.GetOverlappedResult.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(_Overlapped),
            ctypes.POINTER(ctypes.c_ulong),
            ctypes.c_int,
        ]
        kernel32.GetOverlappedResult.restype = ctypes.c_int
        kernel32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
        kernel32.WaitForSingleObject.restype = ctypes.c_ulong
        kernel32.ResetEvent.argtypes = [ctypes.c_void_p]
        kernel32.ResetEvent.restype = ctypes.c_int
        kernel32.CancelIoEx.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        kernel32.CancelIoEx.restype = ctypes.c_int
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_int
        kernel32.GetNamedPipeServerProcessId.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_ulong),
        ]
        kernel32.GetNamedPipeServerProcessId.restype = ctypes.c_int


def encode_request_frame(payload: JsonObject) -> bytes:
    """Encode one request body as a length-prefixed UTF-8 JSON frame."""
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if not encoded or len(encoded) > _MAX_FRAME_BYTES:
        raise XdbgRpcError("request_too_large", "RPC request exceeds the frame limit")
    return len(encoded).to_bytes(4, "little") + encoded


def decode_response_frame(response_raw: bytes) -> JsonObject:
    """Decode a response body, keeping the client's exact protocol errors."""
    try:
        response = json.loads(response_raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise XdbgRpcError("rpc_protocol_error", "RPC response is not valid UTF-8 JSON") from exc
    if not isinstance(response, dict):
        raise XdbgRpcError("rpc_protocol_error", "RPC response must be an object")
    return response
