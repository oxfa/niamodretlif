"""Source input and operator input settings owned by Prepare."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import PurePath
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator


class FetchConfig(BaseModel, extra="forbid"):
    """Fetch timeout settings."""

    request_timeout: float = 30.0


class ManualInputsConfig(BaseModel, extra="forbid"):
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
        path = PurePath(directory)
        if (
            directory in {"", "."}
            or directory.endswith("/")
            or "\\" in directory
            or path.is_absolute()
            or ".." in path.parts
        ):
            raise ValueError(
                f"manual_inputs.{info.field_name} must be a relative directory "
                "inside the repository"
            )
        return path.as_posix()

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


class InputConfig(BaseModel, extra="forbid"):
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


class PrepareSourceSettings(BaseModel, extra="forbid"):
    """Source-reading settings that can vary per source."""

    fetch: FetchConfig = Field(default_factory=FetchConfig)


class PrepareConfig(BaseModel, extra="forbid"):
    """Operator input paths and defaults for reading sources."""

    manual_inputs: ManualInputsConfig = Field(default_factory=ManualInputsConfig)
    defaults: PrepareSourceSettings = Field(default_factory=PrepareSourceSettings)


class SourceConfig(BaseModel, extra="forbid"):
    """Source identity and input fields owned by Prepare."""

    id: str
    enabled: bool = True
    input: InputConfig

    @field_validator("id", mode="after")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("source id must be a non-empty string")
        return stripped


def register_source_id(source_id: str, seen_ids: set[str]) -> None:
    """Register a source ID, including IDs from disabled sources."""
    if source_id in seen_ids:
        raise ValueError(f"duplicate source id {source_id!r}")
    seen_ids.add(source_id)


def validate_enabled_sources(sources: Iterable[SourceConfig]) -> None:
    """Require at least one configured source that Prepare can read."""
    if not any(source.enabled for source in sources):
        raise ValueError("config must include at least one enabled source")
