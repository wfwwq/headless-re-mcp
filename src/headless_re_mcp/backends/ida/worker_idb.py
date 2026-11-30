"""The idalib database behind one worker process.

Opening a sample, deciding whether a packed ``*.i64`` can be reused, clearing
the torn sidecars a killed worker leaves behind, and draining auto-analysis
under a wall-clock budget all live here. Every idalib import stays inside a
function so the module can be imported without IDA present.
"""

from __future__ import annotations

import time
from pathlib import Path

from headless_re_mcp.backends.ida.worker_protocol import JsonObject, _emit

# idalib opens the binary in place, so one sample has one database and a second
# process asking for it is refused with this.
_DATABASE_IN_USE = 4


def _open_database_error(code: int, binary: Path) -> RuntimeError:
    """Say why idalib refused, and whether waiting would have helped.

    Measured with two processes cycling the same fixture, 40 of 50 opens failed
    on code 4 and none did when the same cycles ran one after another. Reported
    as a bare error code and not retryable, it read as a broken sample rather
    than a lock about to be released, and an unattended caller abandoned work it
    only had to repeat -- batch.analyze opens up to eight static sessions at
    once, which is the paths own doing.
    """
    if code == _DATABASE_IN_USE:
        error = RuntimeError(
            f"the IDA database for {binary.name} is already open in another process; "
            "idalib keeps one database per binary, so analyses of the same sample "
            "cannot overlap"
        )
        error.retryable = True  # type: ignore[attr-defined]
        return error
    return RuntimeError(f"idapro.open_database failed with code {code}")


_UNPACKED_IDB_EXTS = (".id0", ".id1", ".id2", ".nam", ".til", ".idb")
_ANALYSIS_BUDGET_S = 45.0
_PROGRESS_EVERY_S = 2.0


def _idb_path_variants(binary: Path, ext: str) -> tuple[Path, Path]:
    return Path(str(binary) + ext), binary.with_suffix(ext)


def _complete_idb_exists(binary: Path) -> bool:
    """True only for a packed ``*.i64`` from a clean close."""
    return any(path.is_file() for path in _idb_path_variants(binary, ".i64"))


def _should_reuse_idb(binary: Path) -> bool:
    return _complete_idb_exists(binary)


def _unpacked_idb_paths(binary: Path) -> list[Path]:
    found: list[Path] = []
    seen: set[Path] = set()
    for ext in _UNPACKED_IDB_EXTS:
        for path in _idb_path_variants(binary, ext):
            if path in seen or not path.is_file():
                continue
            seen.add(path)
            found.append(path)
    return found


def _discard_crash_idb(binary: Path) -> list[str]:
    """Remove the unpacked IDB a killed worker leaves next to the sample.

    idalib writes ``*.id0`` while the database is open and packs ``*.i64`` only
    on a clean close. Reopening that leftover made the next ``static.open``
    spend minutes repairing a gigabyte-sized torn database.
    """
    removed: list[str] = []
    for path in _unpacked_idb_paths(binary):
        try:
            path.unlink()
        except OSError:
            continue
        removed.append(str(path))
    return removed


def _emit_progress(phase: str, started: float, **extra: object) -> None:
    payload: JsonObject = {
        "phase": phase,
        "elapsed_s": round(time.monotonic() - started, 1),
    }
    payload.update(extra)
    _emit({"event": "progress", "data": payload})


def _seed_entry_analysis() -> None:
    import ida_auto
    import ida_entry
    import ida_idaapi
    import ida_nalt

    bad = int(ida_idaapi.BADADDR)
    image = int(ida_nalt.get_imagebase())
    if image != bad:
        ida_auto.auto_make_proc(image)
    try:
        qty = int(ida_entry.get_entry_qty())
    except Exception:
        qty = 0
    for index in range(qty):
        try:
            ordinal = ida_entry.get_entry_ordinal(index)
            ea = int(ida_entry.get_entry(ordinal))
        except Exception:
            continue
        if ea and ea != bad:
            ida_auto.auto_make_proc(ea)


def _drain_auto_analysis(*, budget_s: float = _ANALYSIS_BUDGET_S) -> JsonObject:
    """Drain the auto queue on the main thread, then stop.

    ``auto_wait()`` does not return until every queue is empty. On a packed
    sample that is the whole image, so ``static.open`` looked frozen while IDA
    was still creating functions. ``auto_make_step`` returns to Python after
    each address, which is how progress is emitted without a second thread.
    """
    import ida_auto
    import ida_ida

    started = time.monotonic()
    last_emit = started
    steps = 0
    truncated = False
    min_ea = int(ida_ida.inf_get_min_ea())
    max_ea = int(ida_ida.inf_get_max_ea())
    _emit_progress("auto_analysis", started, steps=0)
    while not ida_auto.auto_is_ok():
        now = time.monotonic()
        if now - started >= budget_s:
            truncated = True
            break
        if now - last_emit >= _PROGRESS_EVERY_S:
            _emit_progress("auto_analysis", started, steps=steps)
            last_emit = now
        if not ida_auto.auto_make_step(min_ea, max_ea):
            break
        steps += 1
    if truncated or not ida_auto.auto_is_ok():
        truncated = True
        try:
            ida_auto.enable_auto(False)
            ida_auto.auto_cancel(min_ea, max_ea)
        except Exception:
            pass
    return {
        "analysis_truncated": truncated,
        "analysis_steps": steps,
        "analysis_s": round(time.monotonic() - started, 1),
    }
