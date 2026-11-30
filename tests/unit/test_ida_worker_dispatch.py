"""The split worker still routes every command its callers dispatch.

The worker used to be one module and is now a facade over ``worker_queries``,
``worker_mutations`` and ``worker_idb``. Nothing else in ``tests/unit`` runs
idalib, so a command dropped from the table while the code moved would only
show up on a machine with IDA installed. The table is asserted against the
command names the static surface already speaks.
"""

from __future__ import annotations

import ast
import inspect
import textwrap

import pytest

from headless_re_mcp.backends.ida import worker
from headless_re_mcp.backends.ida.worker_protocol import WorkerRequestError

COMMANDS = frozenset(
    {
        "overview",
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
        "batch",
    }
)


def _table() -> ast.Dict:
    """The literal ``_dispatch`` builds, without calling any handler."""
    tree = ast.parse(textwrap.dedent(inspect.getsource(worker._dispatch)))
    for node in ast.walk(tree):
        if isinstance(node, ast.Dict):
            return node
    raise AssertionError("_dispatch no longer builds a literal command table")


def test_every_command_still_has_a_handler() -> None:
    table = _table()
    names = [key.value for key in table.keys if isinstance(key, ast.Constant)]
    assert set(names) == COMMANDS
    assert len(names) == len(COMMANDS), "a command name is listed twice"


def test_every_handler_is_a_function_of_the_worker_package() -> None:
    """A handler left behind in the moved module fails here, not at request time."""
    table = _table()
    for key, value in zip(table.keys, table.values, strict=True):
        if isinstance(value, ast.Name):
            handler = getattr(worker, value.id, None)
            assert callable(handler), f"{key.value} points at a missing {value.id}"
            assert handler.__module__.startswith("headless_re_mcp.backends.ida")
        else:
            # overview is a lambda so the table stays one name per command.
            assert isinstance(value, ast.Lambda), f"{key.value} is not a handler"


def test_an_unknown_command_is_still_refused() -> None:
    with pytest.raises(WorkerRequestError) as raised:
        worker._dispatch("no_such_command", {})
    assert raised.value.code == "unknown_command"
