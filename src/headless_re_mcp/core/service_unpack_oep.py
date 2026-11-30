"""What unpack.auto can learn from an already-open debugger for OEP scoring.

The bounded probe is the only place unpack.auto touches the dynamic backend on a
native/VM route, and it is deliberately weak: it lists modules, remembers a base
and offers an OEP score, and never dumps or confirms anything. Kept apart from
the tool surface so the runtime-probe boundary has one home.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from headless_re_mcp.core.models import BackendKind
from headless_re_mcp.unpack.session import UnpackSessionState, append_timeline

if TYPE_CHECKING:
    from headless_re_mcp.core.models import Result
    from headless_re_mcp.core.runtime_state import BackendRuntimeOwner, UnpackStateOwner
    from headless_re_mcp.core.service import _BackendRuntime

JsonObject = dict[str, Any]


class UnpackOepMixin:
    """Bounded runtime probe: modules, a candidate base, an optional OEP score."""

    _runtime_owner: BackendRuntimeOwner[_BackendRuntime]
    _unpack_owner: UnpackStateOwner[UnpackSessionState]

    if TYPE_CHECKING:

        def dynamic_modules(self, session_id: str) -> Result[JsonObject]: ...

        def unpack_score_oep(
            self,
            session_id: str,
            *,
            module_base: int,
            module_size: int,
            observations: list[JsonObject] | None = None,
        ) -> Result[JsonObject]: ...

    def _bounded_runtime_probe(
        self,
        state: UnpackSessionState,
        session_id: str,
        *,
        route: str,
    ) -> tuple[UnpackSessionState, JsonObject]:
        """Best-effort bounded probe for native/VM routes without claiming unpack success.

        If a dynamic backend is already open: list modules, remember a module base,
        and optionally score OEP candidates from live observations. Never dumps or
        confirms OEP automatically.
        """
        from dataclasses import replace as _replace

        probe: JsonObject = {
            "route": route,
            "dynamic_open": False,
            "module_base": None,
            "oep_scored": False,
            "candidate_count": 0,
            "claims_universal_unpack": False,
            "note": (
                "bounded probe only; caller must confirm_oep then dump/rebuild; "
                "does not open a new debugger session"
            ),
        }
        dynamic_open = self._runtime_owner.get(session_id, BackendKind.X64DBG) is not None
        probe["dynamic_open"] = dynamic_open
        if not dynamic_open:
            state = append_timeline(
                state,
                event="bounded_probe_skipped",
                message="dynamic backend not open; open_dynamic+pause before score_oep/dump",
                details={"route": route},
            )
            return state, probe

        modules = self.dynamic_modules(session_id)
        if not modules.ok or modules.data is None:
            state = append_timeline(
                state,
                event="bounded_probe_modules_failed",
                message="modules.list failed during bounded probe",
                details={
                    "error": modules.error.model_dump() if modules.error else None,
                },
            )
            probe["modules_error"] = modules.error.model_dump() if modules.error else None
            return state, probe

        module_list = modules.data.get("modules")
        if not isinstance(module_list, list) or not module_list:
            state = append_timeline(
                state,
                event="bounded_probe_no_modules",
                message="no modules returned for bounded probe",
            )
            return state, probe

        first = module_list[0]
        if not isinstance(first, dict):
            return state, probe
        base = first.get("base")
        size = first.get("size")
        if type(base) is not int or base <= 0:
            return state, probe
        probe["module_base"] = base
        probe["module_size"] = size if type(size) is int else None
        probe["module_name"] = first.get("name")
        state = _replace(state, module_base=base)
        state = append_timeline(
            state,
            event="bounded_probe_modules_listed",
            message="recorded candidate module base for later dump/OEP scoring",
            details={"module_base": base, "module_name": first.get("name")},
        )

        # Optional OEP score when paused; failures stay observable.
        if type(size) is int and size > 0:
            scored = self.unpack_score_oep(
                session_id,
                module_base=base,
                module_size=size,
                observations=None,
            )
            if scored.ok and scored.data is not None:
                probe["oep_scored"] = True
                probe["candidate_count"] = int(scored.data.get("candidate_count") or 0)
                refreshed = self._unpack_owner.get(session_id)
                if refreshed is not None:
                    state = refreshed
            else:
                probe["oep_score_error"] = scored.error.model_dump() if scored.error else None
                state = append_timeline(
                    state,
                    event="bounded_probe_oep_score_deferred",
                    message=(
                        "OEP auto-score unavailable (likely not paused); "
                        "caller may retry unpack.score_oep after pause"
                    ),
                    details=probe.get("oep_score_error"),
                )
        return state, probe
