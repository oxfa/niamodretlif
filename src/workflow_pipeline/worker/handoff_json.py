"""Read strict JSON and atomically publish pipeline handoffs."""

from __future__ import annotations

import json
import math
import os
from collections.abc import Callable
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"invalid JSON constant {value}")


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON object key {key!r}")
        result[key] = value
    return result


def _finite_json_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError(f"nonfinite JSON number {value}")
    return number


def read_handoff_json(path: Path) -> Any:
    """Decode one handoff and reject ambiguous or nonfinite JSON values."""
    try:
        with path.open(encoding="utf-8") as handle:
            return json.load(
                handle,
                object_pairs_hook=_unique_json_object,
                parse_float=_finite_json_float,
                parse_constant=_reject_json_constant,
            )
    except (OSError, RecursionError, ValueError) as exc:
        raise ValueError(f"unable to read JSON handoff {path}: {exc}") from exc


def write_handoff_json(
    path: Path,
    payload: dict[str, Any],
    *,
    verify: Callable[[Path], object] | None = None,
) -> Path:
    """Write a complete handoff and optionally verify it before replacing the destination."""
    path.parent.mkdir(parents=True, exist_ok=True)
    handle = NamedTemporaryFile(
        mode="w", encoding="utf-8", newline="\n", dir=path.parent, delete=False
    )
    temporary = Path(handle.name)
    try:
        with handle:
            json.dump(
                payload,
                handle,
                ensure_ascii=False,
                allow_nan=False,
                sort_keys=True,
                separators=(",", ":"),
            )
            handle.write("\n")
        if verify is not None:
            verify(temporary)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)
    return path
