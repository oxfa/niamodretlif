"""Strict JSON I/O for producer-owned handoff documents."""

from __future__ import annotations

import json
import math
import os
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"invalid JSON constant {value}")


def write_compact_json(path: Path, value: Any) -> None:
    """Write deterministic compact UTF-8 JSON with one trailing newline."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(
        mode="w", encoding="utf-8", newline="\n", dir=path.parent, delete=False
    ) as handle:
        temporary = Path(handle.name)
        try:
            json.dump(
                value,
                handle,
                ensure_ascii=False,
                allow_nan=False,
                sort_keys=True,
                separators=(",", ":"),
            )
            handle.write("\n")
            handle.close()
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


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


def parse_strict_json(text: str) -> Any:
    return json.loads(
        text,
        object_pairs_hook=_unique_json_object,
        parse_float=_finite_json_float,
        parse_constant=_reject_json_constant,
    )


def read_strict_json(path: Path) -> Any:
    """Read UTF-8 JSON with unique object keys and finite numbers."""
    try:
        return parse_strict_json(path.read_text(encoding="utf-8"))
    except (OSError, RecursionError, ValueError) as exc:
        raise ValueError(f"unable to read JSON handoff {path}: {exc}") from exc
