"""Validate the pipeline YAML and compose effective settings for Prepare."""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

from pydantic import Field, ValidationError, field_validator

from workflow_pipeline.aggregate.config import AggregateConfig
from workflow_pipeline.pipeline_run.config_namespace import CONFIG_NAMESPACE_PATTERN
from workflow_pipeline.pipeline_run.config_schema import StrictModel
from workflow_pipeline.prepare.config import (
    InputConfig,
    PrepareConfig,
    PrepareSourceSettings,
)
from workflow_pipeline.worker.config import WorkerConfig, WorkerSourceSettings

try:
    import yaml as YAML_MODULE
except ModuleNotFoundError:  # pragma: no cover
    YAML_MODULE = None


def config_namespace_from_path(path: Path) -> str:
    """Return the strict config-owned namespace derived from a config filename."""
    namespace = path.stem.strip()
    if not namespace:
        raise ValueError(f"config file {path} must have a non-empty filename stem")
    if not CONFIG_NAMESPACE_PATTERN.fullmatch(namespace):
        raise ValueError(
            "config filename stem must match ^[A-Za-z0-9][A-Za-z0-9._-]*$ "
            f"(got {namespace!r})"
        )
    return namespace


def _load_yaml_payload(path: Path) -> dict[str, Any]:
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"unable to read config file {path}: {exc}") from exc
    if YAML_MODULE is None:
        raise ValueError("PyYAML is required to load pipeline config files")
    try:
        payload = YAML_MODULE.safe_load(raw_text)
    except Exception as exc:  # pragma: no cover
        raise ValueError(f"config file {path} is not valid YAML: {exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError("config must be a mapping")
    return payload


class SourceSettings(StrictModel):
    """Partial per-source overrides grouped by the stage that applies them."""

    prepare: PrepareSourceSettings = Field(default_factory=PrepareSourceSettings)
    worker: WorkerSourceSettings = Field(default_factory=WorkerSourceSettings)


class SourceOverrideConfig(StrictModel):
    """One ordered source entry and its stage overrides."""

    id: str
    enabled: bool = True
    input: InputConfig
    settings: SourceSettings = Field(default_factory=SourceSettings)

    @field_validator("id", mode="after")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("source id must be a non-empty string")
        return stripped


class RawPipelineConfig(StrictModel):
    """Stage sections and source declarations as supplied in YAML."""

    sources: list[SourceOverrideConfig] = Field(min_length=1)
    prepare: PrepareConfig = Field(default_factory=PrepareConfig)
    worker: WorkerConfig = Field(default_factory=WorkerConfig)
    aggregate: AggregateConfig


def _merge_nested(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """Recursively merge nested mappings."""
    merged = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _merge_nested(merged[key], value)
        else:
            merged[key] = copy.deepcopy(value)
    return merged


def _format_validation_error(exc: ValidationError, *, prefix: str = "") -> str:
    error = exc.errors()[0]
    location = ".".join(str(part) for part in error["loc"])
    path = ".".join(part for part in (prefix, location) if part)
    return f"{path}: {error['msg']}" if path else error["msg"]


class PipelineConfigLoader:
    """Load YAML and return effective source, runtime, and output settings."""

    def load(self, path: Path) -> dict[str, Any]:
        """Load and validate a YAML pipeline configuration file."""
        config_namespace = config_namespace_from_path(path)
        return self.load_payload(
            _load_yaml_payload(path),
            config_namespace=config_namespace,
            config_path=path,
        )

    def load_payload(
        self,
        payload: dict[str, Any],
        *,
        config_namespace: str,
        config_path: Path,
    ) -> dict[str, Any]:
        """Validate and normalize an already-loaded YAML mapping."""
        try:
            config = RawPipelineConfig.model_validate(payload)
        except ValidationError as exc:
            raise ValueError(_format_validation_error(exc)) from exc

        prepare_defaults = config.prepare.defaults.model_dump()
        worker_defaults = config.worker.defaults.model_dump()
        sources = []
        seen_ids: set[str] = set()
        for index, source in enumerate(config.sources):
            prepare_settings = _merge_nested(
                prepare_defaults, source.settings.prepare.model_dump(exclude_unset=True)
            )
            worker_settings = _merge_nested(
                worker_defaults, source.settings.worker.model_dump(exclude_unset=True)
            )
            try:
                worker_source = WorkerSourceSettings.model_validate(worker_settings)
            except ValidationError as exc:
                raise ValueError(
                    _format_validation_error(
                        exc, prefix=f"sources.{index}.settings.worker"
                    )
                ) from exc

            if source.id in seen_ids:
                raise ValueError(f"duplicate source id {source.id!r}")
            seen_ids.add(source.id)

            sources.append(
                {
                    "id": source.id,
                    "enabled": source.enabled,
                    "input": source.input.model_dump(),
                    **prepare_settings,
                    **worker_source.effective_payload(source_id=source.id),
                }
            )

        if not any(source["enabled"] for source in sources):
            raise ValueError("config must include at least one enabled source")
        return {
            "config_name": config_namespace,
            "config_path": str(config_path),
            "sources": sources,
            "manual_inputs": config.prepare.manual_inputs.model_dump(),
            "worker_runtime": config.worker.runtime.model_dump(),
            "output": config.aggregate.output.model_dump(),
        }
