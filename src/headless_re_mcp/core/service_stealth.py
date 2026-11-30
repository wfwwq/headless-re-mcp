"""x64dbg ScyllaHide stealth configuration at backend-open time.

The headless x64dbg executable carries a ScyllaHide profile in its own ini.
Choosing and applying that profile happens just before a dynamic backend
opens, and is refused while a debugger for the same architecture is live.
Behaviour is unchanged by the move.

The declarations below name the members this mixin borrows from the rest of
``AnalysisService``; mypy checks them against the real definitions."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from headless_re_mcp.backends.x64dbg.stealth import (
    DEFAULT_PROFILE_ID,
    X64_FORBIDDEN_PROFILES,
    StealthError,
    canonical_profile_id,
    layout_for_headless,
    profile_id_for_section,
    summarize_settings,
)
from headless_re_mcp.core.models import Architecture, BackendKind, Result
from headless_re_mcp.core.results import _failure, _success
from headless_re_mcp.core.runtime_state import BackendRuntimeOwner
from headless_re_mcp.core.session import SessionNotFound, SessionRegistry

if TYPE_CHECKING:
    from headless_re_mcp.config import Settings
    from headless_re_mcp.core.service_backends import _BackendRuntime

JsonObject = dict[str, Any]


class StealthMixin:
    """ScyllaHide profile selection and application for the x64dbg backend."""

    settings: Settings
    registry: SessionRegistry
    _runtime_owner: BackendRuntimeOwner[_BackendRuntime]

    if TYPE_CHECKING:

        def packer_classify(
            self,
            session_id: str,
            *,
            use_die: bool = True,
            use_exeinfope: bool = False,
            timeout: float = 30.0,
        ) -> Result[JsonObject]: ...

    def _stealth_layouts(self) -> dict[Architecture, Any]:
        return {
            Architecture.X86: layout_for_headless(
                self.settings.x64dbg_headless_x86, Architecture.X86
            ),
            Architecture.X64: layout_for_headless(
                self.settings.x64dbg_headless_x64, Architecture.X64
            ),
        }

    def _live_stealth_sessions(self, architecture: Architecture) -> tuple[str, ...]:
        live: list[str] = []
        for session_id in self._runtime_owner.active_session_ids(BackendKind.X64DBG):
            try:
                session = self.registry.get(session_id)
            except SessionNotFound:
                continue
            if session.architecture is architecture:
                live.append(session_id)
        return tuple(live)

    def _require_arch_idle_for_stealth(self, architecture: Architecture) -> None:
        live = self._live_stealth_sessions(architecture)
        if live:
            raise StealthError(
                "debugger_already_open",
                (
                    f"cannot change the {architecture.value} ScyllaHide profile "
                    "while a debugger for that architecture is open"
                ),
                details={
                    "architecture": architecture.value,
                    "live_sessions": list(live),
                },
            )

    def dynamic_stealth_status(self, session_id: str | None = None) -> Result[JsonObject]:
        try:
            layouts = self._stealth_layouts()
            payload = summarize_settings(
                enabled=bool(self.settings.x64dbg_stealth_enabled),
                default_profile=self.settings.x64dbg_stealth_profile,
                layouts=layouts,
            )
            payload["live_sessions"] = {
                Architecture.X86.value: list(self._live_stealth_sessions(Architecture.X86)),
                Architecture.X64.value: list(self._live_stealth_sessions(Architecture.X64)),
            }
            payload["ready"] = any(
                bool(item.get("plugin_present"))
                for item in payload["architectures"].values()
            )
            if session_id is not None:
                session = self.registry.get(session_id)
                payload["session_id"] = session_id
                payload["session_architecture"] = session.require_architecture().value
            return _success(payload, backend=BackendKind.X64DBG.value)
        except BaseException as exc:
            return _failure(exc, session_id=session_id, backend=BackendKind.X64DBG.value)

    def dynamic_stealth_set(
        self,
        profile: str,
        session_id: str | None = None,
    ) -> Result[JsonObject]:
        from headless_re_mcp.core.service import apply_profile

        try:
            canonical = canonical_profile_id(profile)
            layouts = self._stealth_layouts()
            if session_id is not None:
                session = self.registry.get(session_id)
                targets: tuple[Architecture, ...] = (session.require_architecture(),)
            else:
                targets = tuple(
                    architecture
                    for architecture, layout in layouts.items()
                    if layout is not None
                )
            if not targets:
                raise StealthError(
                    "plugin_missing",
                    "no x64dbg headless executable is configured",
                )
            applied: list[JsonObject] = []
            for architecture in targets:
                if (
                    architecture is Architecture.X64
                    and canonical in X64_FORBIDDEN_PROFILES
                ):
                    if session_id is not None:
                        raise StealthError(
                            "invalid_params",
                            "armadillo is an x86-only ScyllaHide profile",
                            details={
                                "profile": canonical,
                                "architecture": architecture.value,
                            },
                        )
                    continue
                layout = layouts[architecture]
                if layout is None:
                    raise StealthError(
                        "plugin_missing",
                        f"x64dbg {architecture.value} headless executable is not configured",
                        details={"architecture": architecture.value},
                    )
                self._require_arch_idle_for_stealth(architecture)
                applied.append(
                    apply_profile(
                        layout,
                        canonical,
                        require_plugin=canonical != "off",
                    )
                )
            if not applied:
                raise StealthError(
                    "invalid_params",
                    "armadillo is an x86-only ScyllaHide profile",
                    details={"profile": canonical},
                )
            return _success(
                {
                    "profile": canonical,
                    "applied": applied,
                    "enabled": bool(self.settings.x64dbg_stealth_enabled),
                },
                session_id=session_id,
                backend=BackendKind.X64DBG.value,
            )
        except BaseException as exc:
            return _failure(exc, session_id=session_id, backend=BackendKind.X64DBG.value)

    def _cached_or_detected_stealth_profile(self, session_id: str) -> str | None:
        from headless_re_mcp.core.service import stealth_hint_profile

        session = self.registry.get(session_id)
        cached = stealth_hint_profile(session.metadata)
        if cached is not None:
            return cached
        classified = self.packer_classify(
            session_id, use_die=True, use_exeinfope=False, timeout=30.0
        )
        if not classified.ok or classified.data is None:
            return None
        raw = classified.data.get("stealth_profile")
        if isinstance(raw, str) and raw.strip():
            try:
                return canonical_profile_id(raw)
            except StealthError:
                return None
        return None

    def _prepare_launch_stealth(
        self,
        session_id: str,
        *,
        stealth_profile: str | None,
    ) -> JsonObject:
        from headless_re_mcp.core.service import apply_profile, inspect_layout

        session = self.registry.get(session_id)
        architecture = session.require_architecture()
        layout = self._stealth_layouts()[architecture]
        enabled = bool(self.settings.x64dbg_stealth_enabled)
        explicit = stealth_profile is not None
        inspected = inspect_layout(layout)
        plugin_present = bool(inspected.get("plugin_present"))
        current = inspected.get("current_profile")
        if isinstance(current, str):
            current_id: str | None = current
        else:
            current_id = None
            section = inspected.get("current_section")
            if isinstance(section, str):
                current_id = profile_id_for_section(section)

        stealth_source = "default"
        if stealth_profile is not None:
            desired = canonical_profile_id(stealth_profile)
            stealth_source = "explicit"
        elif not enabled:
            desired = "off"
            stealth_source = "disabled"
        else:
            detected: str | None = None
            if plugin_present:
                detected = self._cached_or_detected_stealth_profile(session_id)
            if detected is not None:
                desired = detected
                stealth_source = "detection"
            elif current_id is not None:
                desired = current_id
                stealth_source = "current"
            else:
                try:
                    desired = canonical_profile_id(self.settings.x64dbg_stealth_profile)
                except StealthError:
                    desired = DEFAULT_PROFILE_ID

        session_open = session_id in self._runtime_owner.active_session_ids(
            BackendKind.X64DBG
        )
        payload: JsonObject = {
            "stealth_profile": desired,
            "stealth_applied": False,
            "stealth_ready": plugin_present,
            "stealth_enabled": enabled,
            "stealth_source": stealth_source,
            "implicit_open": not session_open,
        }

        if layout is None:
            if explicit:
                raise StealthError(
                    "plugin_missing",
                    f"x64dbg {architecture.value} headless executable is not configured",
                    details={"architecture": architecture.value},
                )
            return payload

        live = self._live_stealth_sessions(architecture)

        need_write = current_id != desired
        if explicit and desired != "off" and not plugin_present:
            raise StealthError(
                "plugin_missing",
                f"ScyllaHide plugin files are missing for {architecture.value}",
                details={
                    "architecture": architecture.value,
                    "plugins_dir": inspected.get("plugins_dir"),
                    "plugin": inspected.get("plugin"),
                    "hook_library": inspected.get("hook_library"),
                },
            )
        if not explicit and not plugin_present and enabled:
            return payload
        if need_write:
            if live:
                raise StealthError(
                    "debugger_already_open",
                    (
                        f"cannot change the {architecture.value} ScyllaHide profile "
                        "while a debugger for that architecture is open"
                    ),
                    details={
                        "architecture": architecture.value,
                        "live_sessions": list(live),
                        "requested_profile": desired,
                        "current_profile": current_id,
                    },
                )
            apply_profile(
                layout,
                desired,
                require_plugin=desired != "off" and (enabled or explicit),
            )
        payload["stealth_applied"] = bool(enabled and desired != "off" and plugin_present)
        payload["stealth_profile"] = desired
        return payload
