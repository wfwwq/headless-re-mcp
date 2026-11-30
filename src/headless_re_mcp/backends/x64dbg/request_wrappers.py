"""Thin per-method RPC wrappers for the x64dbg client.

Split out of client.py. Each method shapes one request's parameters and hands
it to ``request``; none of them touch the transport. They moved verbatim, so
every method name, signature, default and parameter order is unchanged.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

from headless_re_mcp.backends.x64dbg.errors import XdbgRpcError
from headless_re_mcp.core.events import (
    DEFAULT_DEBUG_EVENT_BATCH,
    MAX_DEBUG_EVENT_BATCH,
    DebugEventBatch,
    DebugEventProtocolError,
    parse_debug_event_batch,
)

JsonObject = dict[str, Any]

_MAX_JSON_INTEGER = (1 << 63) - 1


class _RequestWrappersMixin:
    """Parameter shaping for the individual RPC methods."""

    if TYPE_CHECKING:

        def request(
            self,
            method: str,
            params: JsonObject | None = None,
            *,
            timeout: float = 10.0,
        ) -> JsonObject: ...

        def _diagnostics(self) -> JsonObject: ...

    def memory_regions(
        self,
        *,
        offset: int = 0,
        limit: int | None = None,
        timeout: float = 30.0,
    ) -> JsonObject:
        """Return a paused-only page of VirtualQuery-style memory regions."""
        params: JsonObject = {"offset": offset}
        if limit is not None:
            params["limit"] = limit
        return self.request("memory.regions", params, timeout=timeout)

    def memory_protect_query(self, address: int, *, timeout: float = 10.0) -> JsonObject:
        """Return the memory region that contains ``address`` (paused-only)."""
        return self.request("memory.protect.query", {"address": address}, timeout=timeout)

    def memory_protection(
        self,
        address: int,
        *,
        rights: str | None = None,
        timeout: float = 10.0,
    ) -> JsonObject:
        """Query or set page rights at ``address`` (paused-only; rights allowlisted)."""
        params: JsonObject = {"address": address}
        if rights is not None:
            params["rights"] = rights
        return self.request("memory.protection", params, timeout=timeout)

    def threads_list(
        self,
        *,
        offset: int = 0,
        limit: int = 256,
        timeout: float = 10.0,
    ) -> JsonObject:
        return self.request(
            "threads.list",
            {"offset": offset, "limit": limit},
            timeout=timeout,
        )

    def threads_current(self, *, timeout: float = 10.0) -> JsonObject:
        return self.request("threads.current", timeout=timeout)

    def threads_context_read(self, tid: int, *, timeout: float = 10.0) -> JsonObject:
        return self.request("threads.context.read", {"tid": tid}, timeout=timeout)

    def threads_context_write(
        self,
        tid: int,
        name: str,
        value: int,
        *,
        timeout: float = 10.0,
    ) -> JsonObject:
        return self.request(
            "threads.context.write",
            {"tid": tid, "name": name, "value": value},
            timeout=timeout,
        )

    def stack_read(
        self,
        *,
        address: int | None = None,
        count: int = 32,
        timeout: float = 10.0,
    ) -> JsonObject:
        params: JsonObject = {"count": count}
        if address is not None:
            params["address"] = address
        return self.request("stack.read", params, timeout=timeout)

    def stack_trace(self, *, limit: int = 256, timeout: float = 10.0) -> JsonObject:
        return self.request("stack.trace", {"limit": limit}, timeout=timeout)

    def disassembly_read(
        self,
        address: int,
        *,
        count: int = 32,
        timeout: float = 10.0,
    ) -> JsonObject:
        return self.request(
            "disassembly.read",
            {"address": address, "count": count},
            timeout=timeout,
        )

    def symbols_list(
        self,
        module_base: int,
        *,
        limit: int = 256,
        timeout: float = 30.0,
    ) -> JsonObject:
        return self.request(
            "symbols.list",
            {"module_base": module_base, "limit": limit},
            timeout=timeout,
        )

    def symbols_resolve(self, expression: str, *, timeout: float = 10.0) -> JsonObject:
        return self.request("symbols.resolve", {"expression": expression}, timeout=timeout)

    def breakpoints_hardware_set(
        self,
        address: int,
        *,
        bp_type: str = "x",
        size: int = 1,
        timeout: float = 10.0,
    ) -> JsonObject:
        return self.request(
            "breakpoints.hardware.set",
            {"address": address, "type": bp_type, "size": size},
            timeout=timeout,
        )

    def breakpoints_hardware_remove(
        self,
        address: int,
        *,
        timeout: float = 10.0,
    ) -> JsonObject:
        return self.request(
            "breakpoints.hardware.remove",
            {"address": address},
            timeout=timeout,
        )

    def breakpoints_hardware_list(self, *, timeout: float = 10.0) -> JsonObject:
        return self.request("breakpoints.hardware.list", timeout=timeout)

    def breakpoints_memory_set(
        self,
        address: int,
        *,
        bp_type: str = "a",
        timeout: float = 10.0,
    ) -> JsonObject:
        return self.request(
            "breakpoints.memory.set",
            {"address": address, "type": bp_type},
            timeout=timeout,
        )

    def breakpoints_memory_remove(
        self,
        address: int,
        *,
        timeout: float = 10.0,
    ) -> JsonObject:
        return self.request(
            "breakpoints.memory.remove",
            {"address": address},
            timeout=timeout,
        )

    def breakpoints_memory_list(self, *, timeout: float = 10.0) -> JsonObject:
        return self.request("breakpoints.memory.list", timeout=timeout)

    def breakpoints_condition_set(
        self,
        address: int,
        expression: str,
        *,
        timeout: float = 10.0,
    ) -> JsonObject:
        return self.request(
            "breakpoints.condition.set",
            {"address": address, "expression": expression},
            timeout=timeout,
        )

    def breakpoints_condition_get(
        self,
        address: int,
        *,
        timeout: float = 10.0,
    ) -> JsonObject:
        return self.request(
            "breakpoints.condition.get",
            {"address": address},
            timeout=timeout,
        )

    def patches_list(self, *, timeout: float = 10.0) -> JsonObject:
        return self.request("patches.list", timeout=timeout)

    def patches_apply(
        self,
        address: int,
        data: str,
        *,
        timeout: float = 10.0,
    ) -> JsonObject:
        return self.request(
            "patches.apply",
            {"address": address, "data": data},
            timeout=timeout,
        )

    def patches_restore(self, address: int, *, timeout: float = 10.0) -> JsonObject:
        return self.request("patches.restore", {"address": address}, timeout=timeout)

    def modules_dump(
        self,
        base: int,
        output_path: str | Path,
        *,
        size: int | None = None,
        timeout: float = 60.0,
    ) -> JsonObject:
        """Dump a module image range to ``output_path`` (artifact path, paused-only)."""
        params: JsonObject = {
            "base": base,
            "output_path": str(Path(output_path)),
        }
        if size is not None:
            params["size"] = size
        return self.request("modules.dump", params, timeout=timeout)

    def pe_headers_runtime(
        self,
        base: int,
        *,
        output_path: str | Path | None = None,
        timeout: float = 30.0,
    ) -> JsonObject:
        """Read paused-only runtime PE headers for the module at ``base``."""
        params: JsonObject = {"base": base}
        if output_path is not None:
            params["output_path"] = str(Path(output_path))
        return self.request("pe.headers.runtime", params, timeout=timeout)

    def imports_scan(
        self,
        module_base: int,
        *,
        search_start: int | None = None,
        search_size: int | None = None,
        max_candidates: int | None = None,
        mode: str | None = None,
        timeout: float = 60.0,
    ) -> JsonObject:
        """Scan for candidate IAT ranges inside a paused module (no blind selection)."""
        params: JsonObject = {"module_base": module_base}
        if search_start is not None:
            params["search_start"] = search_start
        if search_size is not None:
            params["search_size"] = search_size
        if max_candidates is not None:
            params["max_candidates"] = max_candidates
        if mode is not None:
            params["mode"] = mode
        return self.request("imports.scan", params, timeout=timeout)

    def imports_read(
        self,
        iat_va: int,
        size: int,
        *,
        timeout: float = 30.0,
    ) -> JsonObject:
        """Read and resolve one confirmed IAT range against the export catalog."""
        return self.request(
            "imports.read",
            {"iat_va": iat_va, "size": size},
            timeout=timeout,
        )

    def read_events(
        self,
        cursor: int,
        *,
        limit: int = DEFAULT_DEBUG_EVENT_BATCH,
        timeout: float = 10.0,
    ) -> DebugEventBatch:
        if type(cursor) is not int or not 0 <= cursor <= _MAX_JSON_INTEGER:
            raise ValueError("cursor must be a non-negative signed 64-bit integer")
        if type(limit) is not int or not 1 <= limit <= MAX_DEBUG_EVENT_BATCH:
            raise ValueError(f"limit must be between 1 and {MAX_DEBUG_EVENT_BATCH}")
        payload = self.request(
            "events.read",
            {"cursor": cursor, "limit": limit},
            timeout=timeout,
        )
        try:
            return parse_debug_event_batch(
                payload,
                requested_cursor=cursor,
                requested_limit=limit,
            )
        except DebugEventProtocolError as exc:
            raise XdbgRpcError(
                "rpc_protocol_error",
                f"x64dbg returned an invalid event batch: {exc}",
            ) from exc

    def wait_for_state(
        self,
        states: set[str],
        *,
        timeout: float = 30.0,
        after_event_sequence: int | None = None,
        transition_event_kinds: frozenset[str] = frozenset(),
    ) -> JsonObject:
        deadline = time.monotonic() + timeout
        last_state: JsonObject = {}
        event_cursor = after_event_sequence
        transition_observed = after_event_sequence is None
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise XdbgRpcError(
                    "debug_state_timeout",
                    f"x64dbg did not reach {sorted(states)} within {timeout:g} seconds",
                    details={"last_state": last_state, **self._diagnostics()},
                    retryable=True,
                )
            if not transition_observed:
                assert event_cursor is not None
                batch = self.read_events(
                    event_cursor,
                    limit=MAX_DEBUG_EVENT_BATCH,
                    timeout=min(5.0, max(0.1, remaining)),
                )
                event_cursor = batch.next_cursor
                # A wrap-around is not proof the command ran. Resume/step wait
                # for a named transition; treating dropped>0 as that event
                # reports success while the target is still paused.
                transition_observed = any(
                    event.kind in transition_event_kinds for event in batch.events
                )
            last_state = self.request("debug.state", timeout=min(5.0, max(0.1, remaining)))
            if last_state.get("state") in states and transition_observed:
                return last_state
            time.sleep(min(0.05, remaining))
