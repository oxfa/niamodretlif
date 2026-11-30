"""Tests for pipeline configuration validation."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from pydantic import BaseModel

from workflow_pipeline.prepare.config.loader import PipelineConfigLoader
from workflow_pipeline.prepare.config.models import (
    DelegationTTLConfig,
    FallbackSettings,
    HostResolutionConfig,
    IPLocationConfig,
    SourceOverrideConfig,
)


@pytest.fixture(name="source_config_payload")
def _source_config_payload() -> dict[str, Any]:
    """Two ordered source entries with shared defaults and a partial override."""
    return {
        "domain_processing": {
            "fallback_settings": {
                "dns_query": {"default_resolvers": [{"resolver": "1.1.1.1"}]},
                "host_resolution": {
                    "retry_attempts": 5,
                    "resolve_www_for_registrable_domain": False,
                },
            },
            "sources": [
                {
                    "id": "z-override",
                    "input": {"type": "file", "location": "override.txt"},
                    "settings": {
                        "fetch": {"request_timeout": 12.0},
                        "dns_query": {"default_resolvers": []},
                        "host_resolution": {"retry_attempts": 3},
                    },
                },
                {
                    "id": "a-inherit",
                    "input": {"type": "file", "location": "inherit.txt"},
                },
            ],
        },
        "output": {
            "filtered": [{"path": "output/filtered/sample.txt", "format": "plain"}],
            "review": "output/review/sample.csv",
            "unactionable": "output/unactionable/sample.txt",
        },
    }


def test_source_entries_inherit_defaults_independently_in_order(
    source_config_payload: dict[str, Any], tmp_path: Path
) -> None:
    """Merge nested overrides without leaking them into the next source."""
    config = PipelineConfigLoader().load_payload(
        source_config_payload,
        config_namespace="sample",
        config_path=tmp_path / "sample.yaml",
    )
    overridden, inherited = config["domain_processing"]["sources"]
    assert [overridden["id"], inherited["id"]] == ["z-override", "a-inherit"]
    assert "settings" not in overridden
    assert overridden["fetch"]["request_timeout"] == 12.0
    assert overridden["host_resolution"]["retry_attempts"] == 3
    assert overridden["host_resolution"]["resolve_www_for_registrable_domain"] is False
    assert overridden["dns_query"]["default_resolvers"] == []
    fallback_settings = config["domain_processing"]["fallback_settings"]
    assert inherited["fetch"] == fallback_settings["fetch"]
    assert inherited["host_resolution"]["retry_attempts"] == 5
    assert inherited["host_resolution"]["resolve_www_for_registrable_domain"] is False
    assert inherited["dns_query"] == fallback_settings["dns_query"]


def test_sources_inherit_stage_cache_ttls_independently(
    source_config_payload: dict[str, Any], tmp_path: Path
) -> None:
    """Keep stage TTL defaults and explicit source overrides independent."""
    domain_processing = source_config_payload["domain_processing"]
    fallback = domain_processing["fallback_settings"]
    override = domain_processing["sources"][0]["settings"]
    fallback["delegation"] = {"cache_ttl_days": {"actionable": 12}}
    fallback["host_resolution"]["cache_ttl_days"] = {"resolved": 7, "nodata": 0}
    fallback["ip_location"] = {"cache_ttl_days": 3}
    override["delegation"] = {"cache_ttl_days": {"unactionable": 0}}
    override["host_resolution"]["cache_ttl_days"] = {"resolved": None}
    override["ip_location"] = {"cache_ttl_days": 5}
    config = PipelineConfigLoader().load_payload(
        source_config_payload,
        config_namespace="sample",
        config_path=tmp_path / "sample.yaml",
    )
    overridden, inherited = config["domain_processing"]["sources"]
    assert overridden["delegation"]["cache_ttl_days"] == {"actionable": 12, "unactionable": 0}
    assert inherited["delegation"]["cache_ttl_days"] == {"actionable": 12, "unactionable": 1}
    assert overridden["host_resolution"]["cache_ttl_days"] == {
        "resolved": 1, "nodata": 0, "nxdomain": 1,
    }
    assert inherited["host_resolution"]["cache_ttl_days"] == {
        "resolved": 7, "nodata": 0, "nxdomain": 1,
    }
    assert [source["ip_location"]["cache_ttl_days"] for source in (overridden, inherited)] == [5, 3]


@pytest.mark.parametrize(
    ("obsolete_fields", "error_location"),
    [
        ({"cache": {}}, "cache"),
        ({"worker_runtime": {"cache": {}}}, r"worker_runtime\.cache"),
        ({"runtime": {"stage_concurrency": {}}}, "runtime"),
        ({"defaults": {}}, "defaults"),
        ({"sources": []}, "sources"),
        ({"sources": {"defaults": {}, "entries": []}}, "sources"),
        ({"version": 2}, "version"),
    ],
)
def test_config_rejects_obsolete_top_level_fields(
    source_config_payload: dict[str, Any],
    tmp_path: Path,
    obsolete_fields: dict[str, Any],
    error_location: str,
) -> None:
    """Reject obsolete version, source, runtime, and cache settings."""
    source_config_payload.update(obsolete_fields)
    with pytest.raises(ValueError, match=rf"^{error_location}:"):
        PipelineConfigLoader().load_payload(
            source_config_payload,
            config_namespace="sample",
            config_path=tmp_path / "sample.yaml",
        )


@pytest.mark.parametrize(("old_key", "value"), [("defaults", {}), ("entries", [])])
def test_domain_processing_rejects_legacy_child_keys(
    source_config_payload: dict[str, Any], tmp_path: Path, old_key: str, value: object,
) -> None:
    """Require the canonical keys within the domain processing section."""
    source_config_payload["domain_processing"][old_key] = value
    with pytest.raises(ValueError, match=rf"^domain_processing\.{old_key}:"):
        PipelineConfigLoader().load_payload(
            source_config_payload,
            config_namespace="sample",
            config_path=tmp_path / "sample.yaml",
        )


@pytest.mark.parametrize(
    ("model", "payload"),
    [
        (DelegationTTLConfig, {"actionable": -1}),
        (DelegationTTLConfig, {"unactionable": -1}),
        (IPLocationConfig, {"cache_ttl_days": -1}),
    ],
)
def test_cache_ttl_days_must_not_be_negative(
    model: type[BaseModel], payload: dict[str, int]
) -> None:
    """Reject negative cache TTLs across cache configuration models."""
    with pytest.raises(ValueError, match=">= 0"):
        model.model_validate(payload)


@pytest.mark.parametrize(
    "field_name",
    ["fetch", "dns_query", "delegation", "host_resolution", "ip_location"],
)
def test_fallback_settings_reject_explicit_null_mapping_sections(field_name: str) -> None:
    """Fallback sections must be mappings when explicitly supplied."""
    with pytest.raises(ValueError):
        FallbackSettings.model_validate({field_name: None})


@pytest.mark.parametrize(
    "field_name",
    ["fetch", "dns_query", "delegation", "host_resolution", "ip_location"],
)
def test_source_overrides_reject_explicit_null_mapping_sections(
    field_name: str,
) -> None:
    """Optional source override sections must be omitted or mappings."""
    with pytest.raises(ValueError, match=rf"settings\.{field_name}"):
        SourceOverrideConfig.model_validate(
            {
                "id": "source",
                "input": {"type": "file", "location": "source.txt"},
                "settings": {field_name: None},
            }
        )


@pytest.mark.parametrize(
    "field_name",
    ["fetch", "dns_query", "delegation", "host_resolution", "ip_location"],
)
def test_source_rejects_flat_processing_settings(field_name: str) -> None:
    """Source processing settings must appear inside the settings mapping."""
    with pytest.raises(ValueError, match="Extra inputs are not permitted"):
        SourceOverrideConfig.model_validate(
            {
                "id": "source",
                "input": {"type": "file", "location": "source.txt"},
                field_name: {},
            }
        )


@pytest.mark.parametrize(
    ("settings", "error"),
    [(None, "valid dictionary"), ({"unexpected": {}}, r"settings\.unexpected")],
)
def test_explicit_source_settings_require_a_strict_mapping(
    settings: object, error: str
) -> None:
    """Reject null source settings and unknown fields under settings."""
    with pytest.raises(ValueError, match=error):
        SourceOverrideConfig.model_validate(
            {
                "id": "source",
                "input": {"type": "file", "location": "source.txt"},
                "settings": settings,
            }
        )


def test_ip_location_config_rejects_configured_token() -> None:
    """Runtime credentials are accepted only from the worker environment."""
    with pytest.raises(ValueError, match="ip_location.token"):
        IPLocationConfig.model_validate({"token": "secret"})


def test_host_resolution_accepts_www_boolean_and_rejects_unknown_fields() -> None:
    """Validate the WWW setting against the current host-resolution schema."""
    assert HostResolutionConfig().resolve_www_for_registrable_domain is True
    assert (
        HostResolutionConfig.model_validate(
            {"resolve_www_for_registrable_domain": False}
        ).resolve_www_for_registrable_domain
        is False
    )
    with pytest.raises(ValueError, match="unexpected"):
        HostResolutionConfig.model_validate({"unexpected": True})
