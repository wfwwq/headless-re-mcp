"""Entry point of the idalib worker process.

``IdaWorkerClient`` starts this module as
``python -m headless_re_mcp.backends.ida.worker <binary>`` and speaks
newline-delimited JSON over its stdin and stdout. The commands themselves live
in :mod:`worker_queries` and :mod:`worker_mutations`; this module owns the
process: opening the database, the request loop, batching, and the command
table.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections.abc import Callable
from pathlib import Path

from headless_re_mcp.backends.ida.worker_idb import (
    _discard_crash_idb,
    _drain_auto_analysis,
    _emit_progress,
    _open_database_error,
    _seed_entry_analysis,
    _should_reuse_idb,
    _unpacked_idb_paths,
)
from headless_re_mcp.backends.ida.worker_mutations import (
    _bytes_patch,
    _comment_set,
    _function_create,
    _function_delete,
    _name_set,
    _type_apply,
)
from headless_re_mcp.backends.ida.worker_protocol import (
    JsonObject,
    WorkerRequestError,
    _emit,
)
from headless_re_mcp.backends.ida.worker_queries import (
    _basic_blocks,
    _bytes_read,
    _callees,
    _callers,
    _cfg,
    _decompile,
    _disassemble,
    _entrypoints,
    _enums,
    _exports,
    _functions,
    _globals,
    _imports,
    _metadata,
    _names,
    _overview,
    _search_bytes,
    _search_immediate,
    _search_text,
    _segments,
    _strings,
    _structs,
    _types,
    _xrefs_from,
    _xrefs_to,
)
from headless_re_mcp.error_boundary import install_global_exception_hooks, record_exception

_BATCH_MAX_ITEMS = 32
_BATCH_ALLOWED = frozenset(
    {
        "metadata",
        "segments",
        "imports",
        "exports",
        "entrypoints",
        "disassemble",
        "xrefs_to",
        "xrefs_from",
        "callers",
        "callees",
        "basic_blocks",
        "cfg",
        "globals",
        "names",
        "types",
        "structs",
        "enums",
        "bytes_read",
        "search_bytes",
        "search_text",
        "search_immediate",
        "functions",
        "strings",
        "decompile",
        "name_set",
        "comment_set",
        "type_apply",
        "function_create",
        "function_delete",
        "bytes_patch",
    }
)


def _batch(params: JsonObject) -> JsonObject:
    commands = params.get("commands")
    if not isinstance(commands, list):
        raise WorkerRequestError("invalid_argument", "commands must be a list")
    if len(commands) > _BATCH_MAX_ITEMS:
        raise WorkerRequestError(
            "invalid_argument",
            f"batch is limited to {_BATCH_MAX_ITEMS} commands",
            count=len(commands),
            max_items=_BATCH_MAX_ITEMS,
        )
    results: list[JsonObject] = []
    for index, item in enumerate(commands):
        if not isinstance(item, dict):
            raise WorkerRequestError(
                "invalid_argument",
                f"commands[{index}] must be an object",
                index=index,
            )
        command = item.get("command")
        item_params = item.get("params", {})
        if not isinstance(command, str) or not command:
            raise WorkerRequestError(
                "invalid_argument",
                f"commands[{index}].command must be a non-empty string",
                index=index,
            )
        if command == "batch":
            raise WorkerRequestError(
                "invalid_argument",
                "nested batch commands are not allowed",
                index=index,
            )
        if command not in _BATCH_ALLOWED:
            raise WorkerRequestError(
                "invalid_argument",
                f"commands[{index}] uses unsupported command: {command}",
                index=index,
                command=command,
            )
        if not isinstance(item_params, dict):
            raise WorkerRequestError(
                "invalid_argument",
                f"commands[{index}].params must be an object",
                index=index,
            )
        try:
            data = _dispatch(command, item_params)
            results.append({"index": index, "command": command, "ok": True, "data": data})
        except WorkerRequestError as exc:
            results.append(
                {
                    "index": index,
                    "command": command,
                    "ok": False,
                    "error": {
                        "code": exc.code,
                        "message": str(exc),
                        "details": exc.details,
                    },
                }
            )
    return {
        "count": len(results),
        "max_items": _BATCH_MAX_ITEMS,
        "results": results,
    }


def _dispatch(command: str, params: JsonObject) -> JsonObject:
    handlers: dict[str, Callable[[JsonObject], JsonObject]] = {
        "overview": lambda _: _overview(),
        "metadata": _metadata,
        "segments": _segments,
        "imports": _imports,
        "exports": _exports,
        "entrypoints": _entrypoints,
        "disassemble": _disassemble,
        "xrefs_to": _xrefs_to,
        "xrefs_from": _xrefs_from,
        "callers": _callers,
        "callees": _callees,
        "basic_blocks": _basic_blocks,
        "cfg": _cfg,
        "globals": _globals,
        "names": _names,
        "types": _types,
        "structs": _structs,
        "enums": _enums,
        "bytes_read": _bytes_read,
        "search_bytes": _search_bytes,
        "search_text": _search_text,
        "search_immediate": _search_immediate,
        "functions": _functions,
        "strings": _strings,
        "decompile": _decompile,
        "name_set": _name_set,
        "comment_set": _comment_set,
        "type_apply": _type_apply,
        "function_create": _function_create,
        "function_delete": _function_delete,
        "bytes_patch": _bytes_patch,
        "batch": _batch,
    }
    handler = handlers.get(command)
    if handler is None:
        raise WorkerRequestError("unknown_command", f"unsupported worker command: {command}")
    return handler(params)


def run(binary: Path) -> int:
    install_global_exception_hooks("ida-worker")
    opened = False
    try:
        import idapro

        idapro.enable_console_messages(False)
        started = time.monotonic()
        discarded = _discard_crash_idb(binary)
        leftover = _unpacked_idb_paths(binary)
        if leftover:
            locked = leftover[0]
            error = RuntimeError(
                f"leftover IDA database {locked.name} is still locked; "
                "another process is using this sample"
            )
            error.retryable = True  # type: ignore[attr-defined]
            raise error
        reuse_idb = _should_reuse_idb(binary)
        print(
            f"ida-worker reuse_idb={reuse_idb} discarded={len(discarded)}",
            file=sys.stderr,
            flush=True,
        )
        _emit_progress("open_database", started, reused_idb=reuse_idb)
        # Full auto-analysis of a packed image never finishes in a time the
        # caller will wait. The loader still parses PE headers; we then seed
        # the entry and drain the queue with a wall-clock budget.
        open_result = idapro.open_database(str(binary), run_auto_analysis=False)
        if open_result:
            raise _open_database_error(int(open_result), binary)
        opened = True
        if not reuse_idb:
            _seed_entry_analysis()
        analysis = _drain_auto_analysis()
        _emit_progress("overview", started)
        overview = _overview()
        _emit(
            {
                "event": "ready",
                "data": {
                    **overview,
                    "binary": str(binary),
                    "pid": os.getpid(),
                    "reused_idb": reuse_idb,
                    "discarded_sidecars": len(discarded),
                    **analysis,
                },
            }
        )

        for line in sys.stdin:
            request_id: object = None
            try:
                request = json.loads(line)
                if not isinstance(request, dict):
                    raise WorkerRequestError("invalid_request", "request must be a JSON object")
                request_id = request.get("id")
                command = request.get("command")
                params = request.get("params", {})
                if not isinstance(command, str) or not command:
                    raise WorkerRequestError(
                        "invalid_request", "command must be a non-empty string"
                    )
                if not isinstance(params, dict):
                    raise WorkerRequestError("invalid_request", "params must be a JSON object")
                if command == "close":
                    idapro.close_database(True)
                    opened = False
                    _emit({"id": request_id, "ok": True, "data": {"closed": True}})
                    return 0
                _emit({"id": request_id, "ok": True, "data": _dispatch(command, params)})
            except WorkerRequestError as exc:
                _emit(
                    {
                        "id": request_id,
                        "ok": False,
                        "error": {
                            "code": exc.code,
                            "message": str(exc),
                            "details": exc.details,
                            "retryable": False,
                        },
                    }
                )
            except Exception as exc:
                incident = record_exception(exc, context="ida-worker:request")
                _emit(
                    {
                        "id": request_id,
                        "ok": False,
                        "error": {
                            "code": "backend_error",
                            "message": (
                                f"{type(exc).__name__}: {incident['message']} "
                                f"(incident {incident['incident_id']})"
                            ),
                            "details": incident,
                            "retryable": False,
                        },
                    }
                )
        return 0
    except BaseException as exc:
        incident = record_exception(exc, context="ida-worker:fatal")
        _emit(
            {
                "event": "fatal",
                "error": {
                    "code": "worker_start_failed",
                    "message": (
                        f"{type(exc).__name__}: {incident['message']} "
                        f"(incident {incident['incident_id']})"
                    ),
                    "details": incident,
                    # Startup failures are permanent apart from the ones that
                    # are not, and calling those permanent costs a caller the
                    # sample. The exception says which it is when it knows.
                    "retryable": bool(getattr(exc, "retryable", False)),
                },
            }
        )
        return 1
    finally:
        if opened:
            try:
                import idapro

                idapro.close_database(True)
            except Exception:
                pass


def main() -> int:
    parser = argparse.ArgumentParser(description="Persistent IDA idalib JSONL worker")
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    return run(args.binary.resolve(strict=True))


if __name__ == "__main__":
    raise SystemExit(main())
