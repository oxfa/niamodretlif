"""Published output settings owned by Aggregate."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

from pydantic import Field, field_validator, model_validator

from workflow_pipeline.pipeline_run.config_schema import (
    StrictModel,
    is_safe_relative_path,
    validate_unique_output_paths,
)


class FilteredOutputConfig(StrictModel):
    """One filtered output path and its line format."""

    path: str
    format: Literal["plain", "hosts", "adblock"] = "plain"

    @field_validator("path", mode="after")
    @classmethod
    def _validate_path(cls, value: str) -> str:
        path = value.strip()
        if not is_safe_relative_path(path, validate_characters=True):
            raise ValueError(
                "output.filtered[].path must be a safe relative path using "
                "letters, digits, dots, underscores, hyphens, and slashes"
            )
        return Path(path).as_posix()


class OutputConfig(StrictModel):
    """Config-wide publish output settings."""

    filtered: list[FilteredOutputConfig] = Field(min_length=1)
    review: str
    unactionable: str

    @field_validator("review", "unactionable", mode="after")
    @classmethod
    def _validate_output_path(cls, value: str, info: Any) -> str:
        path = value.strip()
        if not is_safe_relative_path(path, validate_characters=True):
            raise ValueError(
                f"output.{info.field_name} must be a safe relative path using "
                "letters, digits, dots, underscores, hyphens, and slashes"
            )
        return Path(path).as_posix()

    @model_validator(mode="after")
    def _validate_output_paths(self) -> "OutputConfig":
        validate_unique_output_paths(
            [*(item.path for item in self.filtered), self.review, self.unactionable]
        )
        return self


class AggregateConfig(StrictModel):
    """Config-wide settings for aggregating and publishing results."""

    output: OutputConfig
