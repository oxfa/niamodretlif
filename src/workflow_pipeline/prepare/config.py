"""Source input and operator input settings owned by Prepare."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

from pydantic import Field, field_validator, model_validator

from workflow_pipeline.pipeline_run.config_schema import StrictModel, is_safe_relative_path


class FetchConfig(StrictModel):
    """Fetch timeout settings."""

    request_timeout: float = 30.0


class ManualInputsConfig(StrictModel):
    """Config-scoped directories for each operator-managed input category."""

    manually_selected_for_filtered: str = "manual_inputs/manually_selected_for_filtered"
    manually_excluded_from_sources: str = "manual_inputs/manually_excluded_from_sources"
    manually_added: str = "manual_inputs/manually_added"

    @field_validator(
        "manually_selected_for_filtered",
        "manually_excluded_from_sources",
        "manually_added",
        mode="after",
    )
    @classmethod
    def _validate_directory(cls, value: str, info: Any) -> str:
        directory = value.strip()
        if not is_safe_relative_path(directory, validate_characters=False):
            raise ValueError(
                f"manual_inputs.{info.field_name} must be a relative directory "
                "inside the repository"
            )
        return Path(directory).as_posix()

    @model_validator(mode="after")
    def _validate_distinct_directories(self) -> "ManualInputsConfig":
        directories = (
            self.manually_selected_for_filtered,
            self.manually_excluded_from_sources,
            self.manually_added,
        )
        if len(set(directories)) != len(directories):
            raise ValueError("manual_inputs category directories must be unique")
        return self


class InputConfig(StrictModel):
    """Input source settings."""

    type: Literal["file", "url"]
    location: str
    format: str = "auto"
    label: str = ""

    @field_validator("location", mode="after")
    @classmethod
    def _validate_location(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("input.location must be a non-empty string")
        return stripped

    @field_validator("format", mode="after")
    @classmethod
    def _normalize_format(cls, value: str) -> str:
        normalized = value.strip().lower()
        allowed_values = {"auto", "plain", "hosts", "adblock", "dnsmasq"}
        if normalized not in allowed_values:
            raise ValueError(
                "input.format must be one of auto, plain, hosts, adblock, dnsmasq"
            )
        return normalized

    @field_validator("label", mode="after")
    @classmethod
    def _normalize_label(cls, value: str) -> str:
        return value.strip()


class PrepareSourceSettings(StrictModel):
    """Source-reading settings that can vary per source."""

    fetch: FetchConfig = Field(default_factory=FetchConfig)


class PrepareConfig(StrictModel):
    """Operator input paths and defaults for reading sources."""

    manual_inputs: ManualInputsConfig = Field(default_factory=ManualInputsConfig)
    defaults: PrepareSourceSettings = Field(default_factory=PrepareSourceSettings)
