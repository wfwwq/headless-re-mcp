"""Worker commands that write to the open database.

Names, comments, applied types, function boundaries and patched bytes. Each
one validates its address against the database first and answers with what it
changed. The idalib imports stay inside the functions so this module imports
without IDA present.
"""

from __future__ import annotations

from headless_re_mcp.backends.ida.worker_protocol import (
    JsonObject,
    WorkerRequestError,
    _integer,
)


def _require_ea_in_database(ea: int) -> None:
    import ida_ida

    min_ea = int(ida_ida.inf_get_min_ea())
    max_ea = int(ida_ida.inf_get_max_ea())
    if not min_ea <= ea < max_ea:
        raise WorkerRequestError(
            "invalid_argument",
            f"address 0x{ea:X} is outside the IDA database range "
            f"[0x{min_ea:X}, 0x{max_ea:X})",
            address=ea,
            min_ea=min_ea,
            max_ea=max_ea,
        )


def _name_set(params: JsonObject) -> JsonObject:
    import ida_name
    import idc

    ea = _integer(params.get("address"), "address")
    _require_ea_in_database(ea)
    name = params.get("name")
    if not isinstance(name, str) or not name.strip():
        raise WorkerRequestError("invalid_argument", "name must be a non-empty string")
    before = idc.get_name(ea) or ""
    ok = bool(ida_name.set_name(ea, name, ida_name.SN_FORCE))
    if not ok:
        raise WorkerRequestError(
            "write_failed",
            f"failed to set name at 0x{ea:X}",
            address=ea,
            name=name,
        )
    after = idc.get_name(ea) or ""
    return {
        "address": ea,
        "name": after,
        "previous_name": before,
        "ok": True,
    }


def _comment_set(params: JsonObject) -> JsonObject:
    import ida_bytes

    ea = _integer(params.get("address"), "address")
    _require_ea_in_database(ea)
    comment = params.get("comment")
    if not isinstance(comment, str):
        raise WorkerRequestError("invalid_argument", "comment must be a string")
    if len(comment) > 4096:
        raise WorkerRequestError(
            "invalid_argument",
            "comment must be at most 4096 characters",
            length=len(comment),
        )
    repeatable = bool(params.get("repeatable", False))
    before = ida_bytes.get_cmt(ea, repeatable) or ""
    ok = bool(ida_bytes.set_cmt(ea, comment, repeatable))
    if not ok:
        raise WorkerRequestError(
            "write_failed",
            f"failed to set comment at 0x{ea:X}",
            address=ea,
        )
    after = ida_bytes.get_cmt(ea, repeatable) or ""
    return {
        "address": ea,
        "comment": after,
        "previous_comment": before,
        "repeatable": repeatable,
        "ok": True,
    }


def _type_apply(params: JsonObject) -> JsonObject:
    import idc

    ea = _integer(params.get("address"), "address")
    _require_ea_in_database(ea)
    type_str = params.get("type")
    if not isinstance(type_str, str) or not type_str.strip():
        raise WorkerRequestError("invalid_argument", "type must be a non-empty string")
    before = idc.get_type(ea) or ""
    ok = bool(idc.SetType(ea, type_str))
    if not ok:
        raise WorkerRequestError(
            "write_failed",
            f"failed to apply type at 0x{ea:X}",
            address=ea,
            type=type_str,
        )
    after = idc.get_type(ea) or ""
    return {
        "address": ea,
        "type": after,
        "previous_type": before,
        "ok": True,
    }


def _function_create(params: JsonObject) -> JsonObject:
    import ida_funcs

    ea = _integer(params.get("address"), "address")
    _require_ea_in_database(ea)
    existing = ida_funcs.get_func(ea)
    if existing is not None and int(existing.start_ea) == ea:
        return {
            "address": ea,
            "created": False,
            "start": int(existing.start_ea),
            "end": int(existing.end_ea),
            "ok": True,
            "note": "function already exists at address",
        }
    ok = bool(ida_funcs.add_func(ea))
    if not ok:
        raise WorkerRequestError(
            "write_failed",
            f"failed to create function at 0x{ea:X}",
            address=ea,
        )
    function = ida_funcs.get_func(ea)
    if function is None:
        raise WorkerRequestError(
            "write_failed",
            f"function create reported success but lookup failed at 0x{ea:X}",
            address=ea,
        )
    return {
        "address": ea,
        "created": True,
        "start": int(function.start_ea),
        "end": int(function.end_ea),
        "ok": True,
    }


def _function_delete(params: JsonObject) -> JsonObject:
    import ida_funcs

    ea = _integer(params.get("address"), "address")
    _require_ea_in_database(ea)
    function = ida_funcs.get_func(ea)
    if function is None:
        raise WorkerRequestError(
            "function_not_found",
            f"no function contains address 0x{ea:X}",
            address=ea,
        )
    start = int(function.start_ea)
    end = int(function.end_ea)
    ok = bool(ida_funcs.del_func(start))
    if not ok:
        raise WorkerRequestError(
            "write_failed",
            f"failed to delete function at 0x{start:X}",
            address=start,
        )
    return {
        "address": start,
        "end": end,
        "deleted": True,
        "ok": True,
    }


def _bytes_patch(params: JsonObject) -> JsonObject:
    import base64

    import ida_bytes

    ea = _integer(params.get("address"), "address")
    _require_ea_in_database(ea)
    raw: bytes | None = None
    if "hex" in params and params.get("hex") is not None:
        hex_value = params.get("hex")
        if not isinstance(hex_value, str):
            raise WorkerRequestError("invalid_argument", "hex must be a string")
        cleaned = "".join(hex_value.split())
        if len(cleaned) % 2 != 0:
            raise WorkerRequestError("invalid_argument", "hex must have even length")
        try:
            raw = bytes.fromhex(cleaned)
        except ValueError as exc:
            raise WorkerRequestError(
                "invalid_argument",
                "hex is not valid hexadecimal",
            ) from exc
    elif "base64" in params and params.get("base64") is not None:
        b64 = params.get("base64")
        if not isinstance(b64, str):
            raise WorkerRequestError("invalid_argument", "base64 must be a string")
        try:
            raw = base64.b64decode(b64, validate=True)
        except Exception as exc:
            raise WorkerRequestError(
                "invalid_argument",
                "base64 is not valid",
            ) from exc
    else:
        raise WorkerRequestError(
            "invalid_argument",
            "bytes.patch requires hex or base64",
        )
    if not raw:
        raise WorkerRequestError("invalid_argument", "patch payload must not be empty")
    if len(raw) > 4096:
        raise WorkerRequestError(
            "invalid_argument",
            "patch payload must be at most 4096 bytes",
            size=len(raw),
        )
    before = ida_bytes.get_bytes(ea, len(raw))
    if before is None:
        raise WorkerRequestError(
            "read_failed",
            f"failed to read {len(raw)} bytes at 0x{ea:X} before patch",
            address=ea,
        )
    before_bytes = bytes(before)
    # IDA 9 idalib may return None from patch_bytes; rely on readback for success.
    ida_bytes.patch_bytes(ea, raw)
    after = ida_bytes.get_bytes(ea, len(raw))
    if after is None or bytes(after) != raw:
        raise WorkerRequestError(
            "write_failed",
            f"failed to patch {len(raw)} bytes at 0x{ea:X}",
            address=ea,
            size=len(raw),
        )
    return {
        "address": ea,
        "size": len(raw),
        "before_hex": before_bytes.hex(),
        "after_hex": raw.hex(),
        "ok": True,
    }
