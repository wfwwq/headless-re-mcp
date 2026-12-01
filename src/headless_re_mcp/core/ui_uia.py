"""UI Automation backend (optional) with PID boundary checks."""

from __future__ import annotations

import os
from typing import Any

from headless_re_mcp.core.ui_win32 import require_allowed_hwnd
from headless_re_mcp.core.windows import UiPidBoundaryError

JsonObject = dict[str, Any]

_MAX_TREE_NODES = 256
_MAX_TREE_DEPTH = 8


def uia_available() -> bool:
    if os.name != "nt":
        return False
    try:
        import uiautomation  # noqa: F401

        return True
    except Exception:
        return False


def _require_uia() -> Any:
    if os.name != "nt":
        raise UiPidBoundaryError(
            "unsupported_on_platform",
            "UI Automation requires Windows",
        )
    try:
        import uiautomation as auto
    except Exception as exc:  # pragma: no cover - optional dep
        raise UiPidBoundaryError(
            "capability_unavailable",
            "uiautomation package is not installed",
            detail=str(exc),
        ) from exc
    return auto


def _control_from_hwnd(hwnd: int, allowed_pids: frozenset[int]) -> Any:
    require_allowed_hwnd(hwnd, allowed_pids)
    auto = _require_uia()
    ctrl = auto.ControlFromHandle(int(hwnd))
    if ctrl is None:
        raise UiPidBoundaryError(
            "not_found",
            "UI Automation could not bind hwnd",
            hwnd=hwnd,
        )
    pid = int(getattr(ctrl, "ProcessId", 0) or 0)
    if pid not in allowed_pids:
        raise UiPidBoundaryError(
            "permission_denied",
            "UIA control ProcessId is outside allowed PIDs",
            hwnd=hwnd,
            process_id=pid,
            allowed_pids=sorted(allowed_pids),
        )
    return ctrl


def _describe_control(ctrl: Any) -> JsonObject:
    rect = None
    try:
        bounding = ctrl.BoundingRectangle
        rect = {
            "left": int(bounding.left),
            "top": int(bounding.top),
            "right": int(bounding.right),
            "bottom": int(bounding.bottom),
        }
    except Exception:
        rect = None
    hwnd = 0
    try:
        hwnd = int(ctrl.NativeWindowHandle or 0)
    except Exception:
        hwnd = 0
    return {
        "hwnd": hwnd,
        "name": str(getattr(ctrl, "Name", "") or ""),
        "automation_id": str(getattr(ctrl, "AutomationId", "") or ""),
        "class_name": str(getattr(ctrl, "ClassName", "") or ""),
        "control_type": str(getattr(ctrl, "ControlTypeName", "") or ""),
        "process_id": int(getattr(ctrl, "ProcessId", 0) or 0),
        "rect": rect,
    }


def build_uia_tree(
    root_hwnd: int,
    allowed_pids: frozenset[int],
    *,
    max_depth: int = 3,
    max_nodes: int = _MAX_TREE_NODES,
) -> JsonObject:
    if max_depth < 0 or max_depth > _MAX_TREE_DEPTH:
        raise UiPidBoundaryError(
            "invalid_params",
            f"max_depth must be 0..{_MAX_TREE_DEPTH}",
            max_depth=max_depth,
        )
    if max_nodes < 1 or max_nodes > _MAX_TREE_NODES:
        raise UiPidBoundaryError(
            "invalid_params",
            f"max_nodes must be 1..{_MAX_TREE_NODES}",
            max_nodes=max_nodes,
        )
    root = _control_from_hwnd(root_hwnd, allowed_pids)
    nodes = 0
    truncated = False
    partial = False

    def walk(ctrl: Any, depth: int) -> JsonObject | None:
        nonlocal nodes, truncated, partial
        if nodes >= max_nodes:
            truncated = True
            return None
        pid = int(getattr(ctrl, "ProcessId", 0) or 0)
        if pid not in allowed_pids:
            return None
        nodes += 1
        item = _describe_control(ctrl)
        item["children"] = []
        item["children_known"] = True
        if depth >= max_depth:
            # The walk stops here by request, so an empty list is not proof the
            # control has no children. partial stays false: nothing failed.
            item["children_known"] = False
            item["children_stop"] = "max_depth"
            return item
        try:
            children = ctrl.GetChildren()
        except Exception as exc:  # noqa: BLE001 - COM can die mid-walk
            # An empty children list said "leaf" even when the query itself
            # failed, so a truncated tree looked complete.
            children = []
            item["children_known"] = False
            item["children_error"] = str(exc) or type(exc).__name__
            partial = True
        for child in children or []:
            if nodes >= max_nodes:
                truncated = True
                break
            child_item = walk(child, depth + 1)
            if child_item is not None:
                item["children"].append(child_item)
        return item

    tree_root = walk(root, 0)
    return {
        "nodes": [tree_root] if tree_root is not None else [],
        "count": nodes,
        "max_depth": max_depth,
        "max_nodes": max_nodes,
        "truncated": truncated,
        "partial": partial,
        "backend": "uia",
    }


def click_hwnd_uia(
    hwnd: int,
    allowed_pids: frozenset[int],
) -> JsonObject:
    ctrl = _control_from_hwnd(hwnd, allowed_pids)
    # Prefer InvokePattern; fall back to legacy mouse click via UIA helpers.
    try:
        pattern = ctrl.GetInvokePattern()
        if pattern is not None:
            pattern.Invoke()
            return {
                "hwnd": hwnd,
                "action": "click",
                "backend": "uia_invoke",
                "name": str(getattr(ctrl, "Name", "") or ""),
            }
    except Exception:
        pass
    try:
        ctrl.Click(simulateMove=False)
        return {
            "hwnd": hwnd,
            "action": "click",
            "backend": "uia_click",
            "name": str(getattr(ctrl, "Name", "") or ""),
        }
    except Exception as exc:
        raise UiPidBoundaryError(
            "backend_error",
            "UIA click/invoke failed",
            hwnd=hwnd,
            detail=str(exc),
        ) from exc


def set_value_uia(
    hwnd: int,
    text: str,
    allowed_pids: frozenset[int],
) -> JsonObject:
    if not isinstance(text, str):
        raise UiPidBoundaryError("invalid_params", "text must be a string")
    if len(text) > 4096:
        raise UiPidBoundaryError("invalid_params", "text exceeds 4096 characters")
    ctrl = _control_from_hwnd(hwnd, allowed_pids)
    failure: Exception | None = None
    pattern: Any = None
    # The pattern query itself can fail transiently (a COM hiccup), so it gets
    # one retry. A failing SetValue is different: the same call on the same
    # pattern fails the same way, so that path goes to a different setter.
    for _attempt in range(2):
        try:
            pattern = ctrl.GetValuePattern()
            break
        except Exception as exc:  # noqa: BLE001 - retried once, reported below
            failure = exc
            pattern = None
    if pattern is not None:
        try:
            pattern.SetValue(text)
            return {
                "hwnd": hwnd,
                "action": "text.set",
                "text": text,
                "backend": "uia_value",
            }
        except Exception as exc:  # noqa: BLE001 - try the other setter below
            failure = exc
    # Asking for the same pattern again and calling the same SetValue cannot
    # succeed; the old "fallback" did exactly that. UIAWrapper's edit-text
    # helper drives the control through a different route, so it is the only
    # genuine retry.
    edit_text = getattr(ctrl, "set_edit_text", None)
    if callable(edit_text):
        try:
            edit_text(text)
            return {
                "hwnd": hwnd,
                "action": "text.set",
                "text": text,
                "backend": "uia_set_edit_text",
            }
        except Exception as exc:  # noqa: BLE001
            failure = exc
    raise UiPidBoundaryError(
        "backend_error",
        "UIA ValuePattern SetValue failed",
        hwnd=hwnd,
        detail=str(failure) if failure is not None else "no value pattern",
    )
