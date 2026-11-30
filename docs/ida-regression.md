# IDA / idalib regression checklist (real machine)

`tests/unit` exercises the IDA paths against fakes: a fake worker, a canned
capability list, a hand-built module mapping. `tests/integration` exercises them
for real, but every idalib gate skips when IDA is absent, and the last real-machine
pass recorded in README had no IDA installed, so the whole chain went unexecuted
for that round. A skipped gate is not a pass.

This is the pass to run on a Windows machine with a real IDA 9.x install before a
release, and whenever `windows-integration` reports the IDA steps as skipped. Each
item gives the command, what a pass looks like, and why the unit suite cannot
stand in for it.

The automated counterpart is `.github/workflows/windows-integration.yml` with
`suite: ida`, which runs the idalib pytest gates plus a
`static.open -> decompile -> sync.resolve_runtime_address` smoke. That workflow
cannot make the judgement calls below: whether an analyzer window appeared,
whether a real UPX binary produced a usable artifact, whether a killed worker's
database lock was actually released.

## Preconditions

- IDA Professional 9.x with IDA Library (idalib) support and Hex-Rays.
- `HEADLESS_RE_IDA_HOME` pointing at the install directory, with `idalib.dll`
  directly under it. `config.json` (`ida_home`) is accepted too; the environment
  variable wins.
- IDA's activation script run against the **same** interpreter that runs these
  commands. This is the step that installs the `idapro` package into that
  interpreter:

  ```powershell
  python "<ida>\idalib\python\py-activate-idalib.py" --ida-install-dir "<ida>"
  ```

- x64dbg headless builds for items 4-6 (`HEADLESS_RE_X64DBG_HEADLESS_X64` and
  `HEADLESS_RE_X64DBG_HEADLESS_X86`, or the matching `config.json` keys).
- Native fixtures built once per checkout:

  ```powershell
  powershell -File .\fixtures\native\build.ps1 -Architecture all
  ```

- The official UPX CLI for item 3, at `HEADLESS_RE_UPX` or
  `artifacts\tools\upx-5.2.0\upx.exe`.
- The package installed in the environment you are checking:

  ```powershell
  python -m pip install -e ".[test,dev,web]"
  ```

Run every snippet from the repository root, with `$env:PYTHONPATH = "src"` set so
`headless_re_mcp` resolves from the checkout.

## 1. `doctor` reports `ida_idalib` ready

```powershell
$env:PYTHONPATH = "src"
python -m headless_re_mcp doctor --json
python -m headless_re_mcp doctor --strict   # exits 0 only when required probes are ready
```

Expect: a probe named `ida_idalib` with `"status": "ready"` and summary
`IDA idalib runtime is importable`. Its details carry `idalib` ending in
`idalib.dll`, an `idapro_module` path under the IDA install, and `probe_exit_code: 0`.
Anything else comes with a `remediation` string: `MISSING` means no install was
found, `BLOCKED` means the library or the Python package is the problem.

**Why this is not a unit test.** `tests/unit/test_doctor*.py` monkeypatch
`find_idalib_library` and the probe subprocess, so they prove the branching, not
that this machine can import `idapro` and expose `open_database`. The failures
that actually happen — activation run against a different interpreter, a missing
VC++ runtime, a 32/64-bit mismatch — pass every unit test and land here.

## 2. `static.open` and `static.decompile` against a real database

```powershell
$env:PYTHONPATH = "src"
@'
from pathlib import Path

from headless_re_mcp.config import Settings
from headless_re_mcp.core.service import AnalysisService

binary = Path(r"artifacts\fixtures-x64\headless_fixture.exe")
service = AnalysisService(Settings.load())
created = service.create_session(str(binary))
assert created.ok, created.error
session_id = created.data["session"]["id"]
try:
    opened = service.open_static(session_id)
    assert opened.ok, opened.error
    backend = opened.data["backend"]
    print("image_base", hex(int(backend["image_base"])))
    print("capabilities", len(backend["capabilities"]))
    assert "static.decompile" in backend["capabilities"], backend["capabilities"]

    code = service.static_decompile(session_id)
    assert code.ok, code.error
    assert code.data["code"].strip()
    print(code.data["code"][:200])
finally:
    service.close_session(session_id)
    service.close_all()
'@ | python -
```

Expect: `image_base 0x140000000` for the x64 fixture, at least the read-only
capability set from `tests/integration/test_m8_static_batch1_gate.py`, and a C
body printed for the entry function. While it runs, `Get-Process ida, ida64, idat,
idat64` must stay empty: idalib opens the database in the worker process, so any
analyzer window means the wrong path was taken.

**Why this is not a unit test.** The fake worker returns a canned capability list
and canned decompilation. Only a real idalib open proves that the database loads
in-process without a window, that Hex-Rays initializes (the capability is added
conditionally on `ida_hexrays.init_hexrays_plugin()`), and that what the agent is
told the backend can do matches what the install can actually do.

## 3. UPX fixture through the unpack chain, then back into IDA

```powershell
$env:PYTHONPATH = "src"
@'
from pathlib import Path

from headless_re_mcp.config import Settings
from headless_re_mcp.core.service import AnalysisService

fixture = Path(r"fixtures\upx\console_fixture-x64.upx.exe")
before = fixture.read_bytes()
service = AnalysisService(Settings.load())
created = service.create_session(str(fixture))
assert created.ok, created.error
session_id = created.data["session"]["id"]
try:
    started = service.unpack_start(
        session_id,
        use_die=False,
        execute_upx=True,
        open_ida=True,
        timeout=300.0,
    )
    assert started.ok, started.error
    unpack = started.data["unpack"]
    print("route", unpack["route"], "phase", unpack["phase"])
    events = [item["event"] for item in unpack["timeline"]]
    assert unpack["route"] == "upx", unpack
    assert unpack["phase"] == "reanalyzed", unpack["phase"]
    assert {"upx_test_ok", "upx_unpacked", "ida_reopened"} <= set(events), events
    assert fixture.read_bytes() == before, "the source fixture was modified"
finally:
    service.close_session(session_id)
    service.close_all()
'@ | python -
```

Expect: `route upx`, `phase reanalyzed`, the three events above, an
`upx_unpacked` artifact under the artifact root (`unpack\<session>\`), and the
input fixture byte-identical afterwards. Repeat with
`fixtures\upx\console_fixture-x86.upx.exe` on an x86-capable runner.

**Why this is not a unit test.** `tests/unit/test_upx_fixtures.py` runs the real
UPX CLI, but it skips whenever `HEADLESS_RE_UPX` is absent — the Linux baseline
reports it as skipped, so a green unit run proves nothing about it — and it
constructs `Settings(ida_home=None)`, so the unpack-to-IDA handoff
(`open_ida=True`, phase `reanalyzed`) is never exercised there.

## 4. Address sync: static VA <-> RVA <-> runtime VA

```powershell
$env:PYTHONPATH = "src"
@'
from pathlib import Path

from headless_re_mcp.config import Settings
from headless_re_mcp.core.service import AnalysisService

binary = Path(r"artifacts\fixtures-x64\headless_fixture.exe")
image = binary.read_bytes()
pe_offset = int.from_bytes(image[0x3C:0x40], "little")
optional = pe_offset + 24
rva = int.from_bytes(image[optional + 16 : optional + 20], "little")

service = AnalysisService(Settings.load())
created = service.create_session(str(binary))
assert created.ok, created.error
session_id = created.data["session"]["id"]
try:
    static_base = int(service.open_static(session_id).data["backend"]["image_base"])
    assert service.open_dynamic(session_id).ok
    assert service.dynamic_launch(
        session_id, arguments="--debug-wait", timeout=60.0
    ).ok
    modules = service.dynamic_modules(session_id).data["modules"]
    module = next(
        item
        for item in modules
        if Path(str(item["path"])).name.casefold() == binary.name.casefold()
    )
    runtime_base = int(module["base"])
    assert runtime_base != static_base, "target did not relocate; rebasing is untested"

    static_entry = static_base + rva
    runtime_entry = runtime_base + rva
    from_static = service.resolve_runtime_address(session_id, static_entry, source="static").data
    from_rva = service.resolve_runtime_address(session_id, rva, source="rva").data
    from_runtime = service.resolve_runtime_address(session_id, runtime_entry, source="runtime").data
    print(hex(static_entry), hex(rva), hex(runtime_entry))
    assert from_static["runtime_address"] == runtime_entry
    assert from_rva["runtime_address"] == runtime_entry
    assert from_runtime["runtime_address"] == runtime_entry
    assert from_runtime["static_address"] == static_entry
    assert from_static["rva"] == rva
finally:
    service.close_session(session_id)
    service.close_all()
'@ | python -
```

Expect: the runtime base differs from the preferred base (the fixture relocates),
and all three coordinate systems resolve to the same runtime address with the same
static address and RVA in the payload.

**Why this is not a unit test.**
`tests/unit/test_dynamic_service.py::test_resolve_runtime_address_rebases_every_coordinate`
builds the mapping by hand, so it proves the arithmetic, not the inputs. It cannot
catch a runtime module list whose path casing differs, a target that did not
actually relocate, or an `image_base` from IDA that disagrees with the PE header —
each of which makes the arithmetic correct and the answer wrong.

## 5. Breakpoint set at a static address is armed at the runtime address

Continues from the session in item 4 (same `static_entry` / `runtime_entry`):

```powershell
$env:PYTHONPATH = "src"
@'
from pathlib import Path

from headless_re_mcp.config import Settings
from headless_re_mcp.core.service import AnalysisService

binary = Path(r"artifacts\fixtures-x64\headless_fixture.exe")
image = binary.read_bytes()
pe_offset = int.from_bytes(image[0x3C:0x40], "little")
rva = int.from_bytes(image[pe_offset + 24 + 16 : pe_offset + 24 + 20], "little")

service = AnalysisService(Settings.load())
created = service.create_session(str(binary))
assert created.ok, created.error
session_id = created.data["session"]["id"]
try:
    static_base = int(service.open_static(session_id).data["backend"]["image_base"])
    assert service.open_dynamic(session_id).ok
    assert service.dynamic_launch(session_id, arguments="--debug-wait", timeout=60.0).ok
    modules = service.dynamic_modules(session_id).data["modules"]
    module = next(
        item
        for item in modules
        if Path(str(item["path"])).name.casefold() == binary.name.casefold()
    )
    static_entry = static_base + rva
    runtime_entry = int(module["base"]) + rva

    armed = service.dynamic_breakpoint_set(session_id, static_entry, address_space="static")
    assert armed.ok, armed.error
    listed = service.dynamic_breakpoints(session_id).data["breakpoints"]
    addresses = {int(item["address"]) for item in listed}
    print("listed", [hex(item) for item in sorted(addresses)])
    assert runtime_entry in addresses, addresses
    assert static_entry not in addresses, "the static address was armed verbatim"
    assert service.dynamic_breakpoint_remove(session_id, runtime_entry).ok

    traced = service.trace_api_arguments(
        session_id, address=runtime_entry, max_hits=1, timeout=60.0
    )
    assert traced.ok, traced.error
    assert traced.data["hit_count"] == 1, traced.data
finally:
    service.close_session(session_id)
    service.close_all()
'@ | python -
```

Expect: the listed breakpoint address is the runtime address, the static address
never reaches the debugger, and the trace hits once — which is the only proof that
the armed address is where execution actually arrives.

**Why this is not a unit test.** With a fake debugger the address is whatever the
fake echoes back. Whether x64dbg accepted a software breakpoint at that address,
and whether execution ever stops there, needs a real relocated process; a wrong
rebase still produces `ok=True` from a fake and a "successful" arm from a debugger
that will never hit it.

## 6. `session.recover` after killing the IDA worker

```powershell
$env:PYTHONPATH = "src"
@'
import subprocess
import time
from pathlib import Path

from headless_re_mcp.config import Settings
from headless_re_mcp.core.models import BackendKind
from headless_re_mcp.core.service import AnalysisService

binary = Path(r"artifacts\fixtures-x64\headless_fixture.exe")
service = AnalysisService(Settings.load())
created = service.create_session(str(binary))
assert created.ok, created.error
session_id = created.data["session"]["id"]
try:
    assert service.open_static(session_id).ok
    assert service.static_functions(session_id, limit=1).ok

    # Same accessor the integration gate uses; there is no public pid surface.
    runtime = service._runtimes.get((session_id, BackendKind.IDA))
    assert runtime is not None
    worker_pid = runtime.worker.pid
    print("killing ida worker", worker_pid)
    subprocess.run(
        ["taskkill", "/PID", str(worker_pid), "/F"], check=True, capture_output=True
    )
    deadline = time.monotonic() + 30.0
    while time.monotonic() < deadline:
        if not service.static_functions(session_id, limit=1).ok:
            break
        time.sleep(0.2)
    else:
        raise AssertionError("the service never noticed the killed worker")

    recovered = service.session_recover(session_id, ["ida"]).data
    print(recovered)
    assert recovered["failed"] == 0, recovered
    assert recovered["recovered"] >= 1, recovered
    assert recovered["backends"][0]["action"] == "reopened", recovered["backends"]

    # A recovered session is only useful if it answers again.
    assert service.static_functions(session_id, limit=1).ok
finally:
    service.close_session(session_id)
    service.close_all()
'@ | python -
```

Expect: `failed 0`, `recovered 1`, action `reopened`, and a working
`static.functions` call afterwards. If the death was detected mid-call the session
can be `FAILED` instead, in which case `replaced` is `true` and the payload's
`session_id` is the replacement — use that id for later calls. Both are real
recoveries; `recovered 0` is the failure.

The x64dbg variant of the same check is in
`tests/integration/test_composite_tools_gate.py::test_session_recover_rebuilds_after_a_real_worker_kill`
(`debugger_pid` from `dynamic_state`, then `taskkill /PID <pid> /T /F`).

**Why this is not a unit test.** Unit tests replace the worker with a fake whose
death is a flag. They cannot prove that Windows released the `.i64` database lock
when the process died, that reopening finds and reuses the existing database, or
that the replacement worker answers a real request — which is exactly what fails
when a worker is killed rather than closed.

## Reading the CI result

`windows-integration` with `suite: ida` writes an **IDA gates** table to the run
summary. Each row carries the step's outcome and a verdict:

| Outcome | Verdict | Meaning |
| --- | --- | --- |
| `success` | PASS | The step ran and every check passed. |
| `skipped` | SKIPPED - not verified | IDA was missing (preflight) or the preflight failed. Nothing was verified; the run also emits a warning annotation. |
| `failure` | FAIL | IDA was present and something broke. |

The preflight row is worded so a successful probe is not mistaken for a verified
backend: it reads `PASS - IDA found` or `IDA NOT FOUND - gates below skipped`.
A skipped IDA row plus a green job means "x64dbg only". Treat it as unverified and
run this checklist on a machine with IDA before releasing.

## Sign-off

| # | Item | Result | Machine | Date | Notes |
| --- | --- | --- | --- | --- | --- |
| 1 | `doctor` `ida_idalib` ready | | | | |
| 2 | `static.open` + `static.decompile` | | | | |
| 3 | UPX fixture -> `reanalyzed` | | | | |
| 4 | static VA <-> RVA <-> runtime VA | | | | |
| 5 | Breakpoint at a static address | | | | |
| 6 | `session.recover` after worker kill | | | | |
