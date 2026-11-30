"""Config normalization owner."""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ValidationError

from workflow_pipeline.prepare.config import models
from workflow_pipeline.worker.ip_location.policy import IPLocationConfigPolicy


class ConfigNormalizer:
    """Apply fallback settings and resolve effective stage settings per source."""

    def __init__(
        self, *, ip_location_policy: IPLocationConfigPolicy | None = None
    ) -> None:
        self.ip_location_policy = ip_location_policy or IPLocationConfigPolicy()

    def explicit_model_dump(self, model: BaseModel) -> dict[str, Any]:
        """Return only fields explicitly provided by the user."""
        payload: dict[str, Any] = {}
        for field_name in model.model_fields_set:
            value = getattr(model, field_name)
            if isinstance(value, BaseModel):
                payload[field_name] = self.explicit_model_dump(value)
            elif isinstance(value, list):
                payload[field_name] = [
                    (
                        self.explicit_model_dump(item)
                        if isinstance(item, BaseModel)
                        else copy.deepcopy(item)
                    )
                    for item in value
                ]
            elif isinstance(value, dict):
                payload[field_name] = copy.deepcopy(value)
            else:
                payload[field_name] = copy.deepcopy(value)
        return payload

    def merge_nested(
        self, base: dict[str, Any], override: dict[str, Any]
    ) -> dict[str, Any]:
        """Recursively merge nested mappings."""
        merged = copy.deepcopy(base)
        for key, value in override.items():
            if isinstance(value, dict) and isinstance(merged.get(key), dict):
                merged[key] = self.merge_nested(merged[key], value)
            else:
                merged[key] = copy.deepcopy(value)
        return merged

    def finalize_dns_stage_defaults(self, source_payload: dict[str, Any]) -> None:
        """Apply derived host-resolution defaults after source/default merging."""
        host_resolution = source_payload["host_resolution"]
        if host_resolution.get("enabled") is None:
            host_resolution["enabled"] = bool(source_payload["ip_location"]["enabled"])

    def format_validation_error(self, exc: ValidationError) -> str:
        """Return the first pydantic validation error as an actionable path."""
        error = exc.errors()[0]
        location = ".".join(str(part) for part in error.get("loc", ()))
        message = str(error.get("msg", "invalid configuration"))
        return f"{location}: {message}" if location else message

    def normalize_sources(
        self,
        *,
        sources: list[models.SourceOverrideConfig],
        fallback_settings: dict[str, Any],
    ) -> list[dict[str, Any]]:
        """Return source configs after applying fallback and derived DNS settings."""
        normalized_sources: list[dict[str, Any]] = []
        seen_source_id_values: set[str] = set()
        for source in sources:
            overrides = self.explicit_model_dump(source.settings)
            merged_source = self.merge_nested(fallback_settings, overrides)
            merged_source["id"] = source.id
            merged_source["enabled"] = source.enabled
            merged_source["input"] = source.input
            try:
                normalized_source = models.EffectiveSourceConfig.model_validate(
                    merged_source
                )
            except ValidationError as exc:
                raise ValueError(self.format_validation_error(exc)) from exc
            if normalized_source.id in seen_source_id_values:
                raise ValueError(f"duplicate source id {normalized_source.id!r}")
            seen_source_id_values.add(normalized_source.id)
            source_dict = normalized_source.model_dump()
            self.finalize_dns_stage_defaults(source_dict)
            normalized_sources.append(source_dict)
        return normalized_sources

    def normalize(
        self,
        raw_config: models.RawPipelineConfig,
        *,
        config_namespace: str,
        config_path: Path,
    ) -> dict[str, Any]:
        """Return the runtime-ready normalized config payload."""
        fallback_settings = raw_config.domain_processing.fallback_settings.model_dump()
        normalized_sources = self.normalize_sources(
            sources=raw_config.domain_processing.sources,
            fallback_settings=fallback_settings,
        )
        try:
            normalized_config = models.NormalizedPipelineConfig.model_validate(
                {
                    "config_name": config_namespace,
                    "config_path": str(config_path),
                    "domain_processing": {
                        "fallback_settings": fallback_settings,
                        "sources": normalized_sources,
                    },
                    "output": raw_config.output.model_dump(),
                    "manual_inputs": raw_config.manual_inputs.model_dump(),
                    "worker_runtime": raw_config.worker_runtime.model_dump(),
                }
            )
        except ValidationError as exc:
            raise ValueError(self.format_validation_error(exc)) from exc

        normalized_payload = normalized_config.model_dump()
        domain_processing = normalized_payload["domain_processing"]
        self.ip_location_policy.inject_effective_fields(
            domain_processing["fallback_settings"]["ip_location"]
        )
        for source in domain_processing["sources"]:
            ip_location = source["ip_location"]
            source_label = f"domain_processing.sources[{source['id']!r}]"
            self.ip_location_policy.inject_effective_fields(ip_location)
            self.ip_location_policy.validate_ip_locationjs_region_rules(
                ip_location, source_label=source_label
            )
        return normalized_payload
