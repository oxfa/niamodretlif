"""Publish settings shared by Prepare and Aggregate."""

from __future__ import annotations

import re
from pathlib import PurePath
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator


def _normalize_output_path(value: str, *, field: str) -> str:
    text = value.strip()
    path = PurePath(text)
    if (
        not re.fullmatch(r"[A-Za-z0-9._/-]+", text)
        or text == "."
        or text.endswith("/")
        or path.is_absolute()
        or ".." in path.parts
    ):
        raise ValueError(
            f"{field} must be a safe relative path using "
            "letters, digits, dots, underscores, hyphens, and slashes"
        )
    return path.as_posix()


def validate_unique_output_paths(paths: list[str]) -> None:
    """Require a separate destination for each published output."""
    if len(set(paths)) != len(paths):
        raise ValueError("output paths must be unique")


class FilteredOutputConfig(BaseModel, extra="forbid"):
    """One filtered output path and its line format."""

    path: str
    format: Literal["plain", "hosts", "adblock"] = "plain"

    @field_validator("path", mode="after")
    @classmethod
    def _validate_path(cls, value: str) -> str:
        return _normalize_output_path(value, field="output.filtered[].path")


class OutputConfig(BaseModel, extra="forbid"):
    """Config-wide publish output settings."""

    filtered: list[FilteredOutputConfig] = Field(min_length=1)
    review: str
    unactionable: str

    @field_validator("review", "unactionable", mode="after")
    @classmethod
    def _validate_output_path(cls, value: str, info: Any) -> str:
        return _normalize_output_path(value, field=f"output.{info.field_name}")

    @model_validator(mode="after")
    def _validate_output_paths(self) -> "OutputConfig":
        validate_unique_output_paths(
            [*(item.path for item in self.filtered), self.review, self.unactionable]
        )
        return self


class AggregateConfig(BaseModel, extra="forbid"):
    """Config-wide settings for aggregating and publishing results."""

    output: OutputConfig
