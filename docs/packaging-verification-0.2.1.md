# Packaging verification — 0.2.1 (Linux x86_64, HEAD c966cffe3)

Read-only audit of the release artifacts: does an installed wheel/sdist actually
run, and where does a wheel install still behave like a source checkout?

This file is the only change on this branch. No production code, no
`pyproject.toml`, no tests were modified.

## Verdict

Publishable for the Linux core and the `[web]` extra: both artifacts build,
`twine check --strict` passes, and a clean venv install runs `doctor`,
`config generate`, the stdio MCP server and the web console.

One wheel-only defect blocks the `[native]` extra: `native_app/bootstrap.py`
resolves the "repo root" to the interpreter's `lib/python3.X` and runs
`pip install -e` there, which pip refuses. If the published package advertises
`[native]`, fix B1 first; otherwise publishing is fine and B1 can follow.

## Artifacts

| artifact | size | entries |
| --- | --- | --- |
| `headless_re_mcp-0.2.1-py3-none-any.whl` | 815,240 B | 230 (225 package files, byte-for-byte the 225 files under `src/headless_re_mcp`) |
| `headless_re_mcp-0.2.1.tar.gz` | 712,102 B | 233 |

The sdist rebuilds a wheel with exactly the same file set as the direct build,
and `python -m twine check --strict dist/*` reports PASSED for both.

## Blocking defect

### B1 — `[native]` first-run setup runs `pip install -e` in `lib/python3.X`

`src/headless_re_mcp/native_app/bootstrap.py:22-33`

```python
root = Path(__file__).resolve().parents[3]   # native_app -> headless_re_mcp -> src -> repo
if not (root / "src" / "headless_re_mcp").is_dir():
    from headless_re_mcp.config import repo_root
    root = repo_root()                        # also wrong outside a source tree
...
os.chdir(root)
```

Installed from a wheel, `parents[3]` is `<venv>/lib/python3.12`, and the
fallback `config.repo_root()` (`config.py:488-490`, `parents[2]` of
`config.py`) lands on the same directory, so the guard never fires.

Consequences, all reachable from a PyPI install of `headless-re-mcp[native]`:

- `native_app/gui.py:159` shows that path as the repository root.
- `bootstrap.py:181` / `:190` spawn `serve` and `serve-web` with `cwd=<venv>/lib/python3.12`.
- `bootstrap.py:294` → `pip_install_editable()` (`:156-174`) runs
  `pip install -e ".[dev,ida,pe,web]"` in that directory.

Reproduce (Python 3.12 wheel venv):

```console
$ cd $(python -c 'import sysconfig;print(sysconfig.get_paths()["stdlib"])')
$ /tmp/venv-wheel/bin/python -m pip install -e ".[dev,ida,pe,web]"
ERROR: file:///tmp/venv-wheel/lib/python3.12 does not appear to be a Python
project: neither 'setup.py' nor 'pyproject.toml' found.
```

and the resolution itself:

```console
$ /tmp/venv-wheel/bin/python -c "from headless_re_mcp.native_app.bootstrap import ensure_repo_on_path as f; print(f())"
/tmp/venv-wheel/lib/python3.12
```

Not reproducible further here: PySide6 is not installed and the host has no
display, so the GUI itself was not driven.

## Non-blocking defects

### N1 — `repo_root()` is wrong for every non-source install

`src/headless_re_mcp/config.py:488-490`. In a wheel install it returns
`<venv>/lib/python3.12`. It leaks into API responses:

```console
$ curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:18085/api/setup/status
{"ok":true,...,"repo_root":"/tmp/venv-web/lib/python3.12",...}
$ curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:18085/api/deps
{"ok":true,"external_root":"/tmp/venv-web/lib/python3.12/external",...}
```

Same value at `web/setup.py:197` and `web/deps.py:46`. Cosmetic for the console,
but see N2.

### N2 — the `sync_x64dbg` setup step can never succeed from a wheel

`src/headless_re_mcp/web/setup.py:205-230` reads `repo_root()/artifacts/x64dbg-<arch>/Release`
and writes `repo_root()/external/x64dbg-<arch>`. From a wheel both are inside
`lib/python3.12`, so the step reports `source Release/headless.exe missing`
unless the user pre-created that tree. It never writes outside, so it fails
closed. Windows-only impact; unverified on Windows.

### N3 — the "SPA missing" hint tells pip users to run a source-tree command

`src/headless_re_mcp/web/routes/spa.py:38-42` returns 503 with
`WebUI build missing; run: cd webui; npm ci; npm run build`, but `webui/` is in
neither the wheel nor the sdist. Unreachable in practice because the built
bundle ships in both artifacts.

### N4 — `serve-web` without `[web]` reports an internal error, not the documented hint

`src/headless_re_mcp/web/app.py:33-37` guards the import, but never runs:
`headless_re_mcp/web/__init__.py` imports `web.app` at package import, which
imports `fastapi` at module scope.

```console
$ /tmp/venv-wheel/bin/python -m headless_re_mcp serve-web --port 18099
{"ok": false, ..., "error": {"code": "internal_error", "message": "Unexpected
ModuleNotFoundError: No module named 'fastapi'. Incident ... was written to the
local log."}}
```

Pre-existing and not wheel-specific; both a source checkout and a wheel behave
the same.

### N5 — the web-console startup banner is lost when stdout is redirected

`serve-web` prints the URL and token path before `uvicorn.run()`, but Python
block-buffers stdout when it is not a tty, so `... serve-web > log 2>&1`
produces a 0-byte log (`timeout 6 ... serve-web`, then `wc -c` → 0). With
`python -u` the banner appears. Affects service/supervisor deployments that read
the URL from the log. Not packaging-specific.

### N6 — release automation has no sdist/wheel publish or verification step

`.github/workflows/release.yml` builds and verifies only the MSI; `.github/workflows/ci.yml:145-148`
runs `python -m build` without `twine check` and without installing the wheel
into a clean venv, and every smoke test in CI (`:137-143`) runs from the source
tree. Nothing in the repository mentions PyPI or twine. The checks in this file
are currently manual and would not catch a regression at CI time.

## Verified

Environment: Ubuntu 24.04, Python 3.12.3 (also 3.11.17 and 3.13.16 via uv),
wheel installed with plain `pip install <whl>` and `pip install '<whl>[web]'`
into throwaway venvs, `HOME` pointed at an empty directory, cwd outside the
repository.

| check | command | result |
| --- | --- | --- |
| build | `python -m build` | sdist + wheel built |
| metadata | `python -m twine check --strict dist/*` | PASSED, PASSED |
| base install | `pip install dist/*.whl` | ok, `pip check` clean |
| web install | `pip install 'dist/*.whl[web]'` | ok, `pip check` clean |
| console script | `headless-re-mcp doctor --json` | `ready: true`, exit 0 |
| doctor required probes | — | `platform`, `python` both `ready`; no `blocked` probe |
| doctor strict | `python -m headless_re_mcp doctor --strict` | exit 0 |
| config generate | `python -m headless_re_mcp config generate --skip-doctor --no-examples --output /tmp/cfg.json` | exit 0, `json.ok == true`, no `PYTHONPATH` embedded |
| generated config used as-is | MCP client with `/tmp/cfg.json` `stdio` block | initialize ok, 265 tools |
| stdio server | `python -m headless_re_mcp serve` via `mcp` client | initialize ok, 265 tools; EOF on stdin exits 0 |
| web factory | `from headless_re_mcp.web.app import create_app` | imports on 3.12/3.11/3.13; builds a `FastAPI` app |
| web console | detached `serve-web --port 18085`, then `curl` | `/healthz` 200, `/readyz` 200, `/?token=…` 200 (SPA index), `/assets/index-BHTGSNhj.js` 200 (269,896 B), `/assets/index-CW3kRs-t.css` 200 (34,612 B), `/api/meta` 200, unauthenticated `/` 401; stopped afterwards, port released |
| every module imports | walk all 205 modules in the base venv | only `native_app.gui` (PySide6) and `web` (fastapi) fail — exactly the two declared extras |
| wheel contents | compare against `src/headless_re_mcp` | 0 missing, 0 extra |
| wheel data files | direct check | `web/spa/index.html` + 2 assets, `web/static/index.html`, `backends/ghidra/scripts/ExportJson.py`, `dependency_release.json`, `py.typed` all present |
| sdist contents | `tar -tzf` | `src/`, `pyproject.toml`, `README.md`, `LICENSE`, `setup.py`, `start_web.py`, `upstream.lock.json`; nothing `setup.py` imports is missing |
| sdist install | `pip install dist/*.tar.gz` | ok, `doctor` ready, package data intact |
| sdist bootstrap | `python setup.py --skip-pip --non-interactive` inside the unpacked sdist | exit 0, `doctor.ready = True` |
| Windows-bundle logic on Linux | `python setup.py --help`; full run above | `DEFAULT_EXTRAS = pe,web,android,browser,proxy`; `windows_dependency_release` reported `unsupported_on_platform` with `ok: true`; IDA is `optional`, exit 0 |
| committed SPA freshness | `npm ci && npx vite build --outDir /tmp/spa-build`, then `diff -r` | identical to `src/headless_re_mcp/web/spa` |
| unit suite (baseline) | `python -m pytest tests/unit -q -rs --timeout=120` | 6043 passed, 54 skipped, 212 s |

`packaging/wix/*` and `scripts/*.ps1` are in neither artifact. Nothing under
`src/` reads them (only `tests/unit/test_repository_hygiene.py` pins their
names), so this is by design: they are source-tree release tooling.

## Not verified

- Windows: wheel install, x64dbg/MSI paths, `sync_x64dbg` (N2 is a code reading,
  not an observation), Win32 UI backends.
- `[native]` GUI under PySide6 with a display — B1 is proven at the resolver and
  pip level, not by clicking through the GUI.
- Real backends (IDA, Ghidra, radare2, adb, …): not installed on this host, so
  only their `doctor` probes were exercised.
- An actual `twine upload`: no credentials, and publishing was out of scope.
- Python 3.14: not installed and not claimed by the classifiers.
