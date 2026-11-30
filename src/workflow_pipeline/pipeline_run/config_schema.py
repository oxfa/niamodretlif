"""Shared primitives for stage configuration models."""

from __future__ import annotations

import re
from pathlib import Path

from pydantic import BaseModel, ConfigDict


def is_safe_relative_path(value: str, *, validate_characters: bool) -> bool:
    """Return whether a config path stays relative and inside the repository."""
    path_value = value.strip()
    if not path_value or path_value == "." or path_value.endswith("/") or "\\" in path_value:
        return False
    if validate_characters and not re.fullmatch(r"[A-Za-z0-9._/-]+", path_value):
        return False
    path = Path(path_value)
    return not path.is_absolute() and ".." not in path.parts


def validate_unique_output_paths(paths: list[str]) -> None:
    """Require a separate destination for each published output."""
    if len(set(paths)) != len(paths):
        raise ValueError("output paths must be unique")


class StrictModel(BaseModel):
    """Base model that rejects unknown fields."""

    model_config = ConfigDict(extra="forbid")
