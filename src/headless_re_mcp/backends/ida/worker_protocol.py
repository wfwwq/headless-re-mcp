"""Request parsing, reply shaping and the worker's error type.

Nothing here touches idalib: the helpers only read request fields, page a list
into the reply shape every listing command shares, and write one JSON object
per line to stdout.
"""

from __future__ import annotations

import json
import sys
from typing import Any

JsonObject = dict[str, Any]


class WorkerRequestError(RuntimeError):
    def __init__(self, code: str, message: str, **details: object) -> None:
        super().__init__(message)
        self.code = code
        self.details = details


def _emit(payload: JsonObject) -> None:
    sys.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def _paging(params: JsonObject) -> tuple[int, int]:
    offset = _integer(params.get("offset", 0), "offset")
    limit = _integer(params.get("limit", 100), "limit")
    if offset < 0:
        raise WorkerRequestError("invalid_argument", "offset must be non-negative", offset=offset)
    if limit < 1 or limit > 1000:
        raise WorkerRequestError(
            "invalid_argument", "limit must be between 1 and 1000", limit=limit
        )
    return offset, limit


def _integer(value: object, name: str) -> int:
    if isinstance(value, bool):
        raise WorkerRequestError("invalid_argument", f"{name} must be an integer")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value, 0)
        except ValueError as exc:
            raise WorkerRequestError(
                "invalid_argument", f"{name} must be an integer", value=value
            ) from exc
    raise WorkerRequestError("invalid_argument", f"{name} must be an integer", value=value)


def _page_items(items: list[JsonObject], offset: int, limit: int) -> JsonObject:
    window = items[offset : offset + limit]
    return {
        "items": window,
        "offset": offset,
        "limit": limit,
        "returned": len(window),
        "total": len(items),
    }
