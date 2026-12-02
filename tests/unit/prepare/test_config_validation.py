"""Tests for pipeline configuration validation."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from textwrap import dedent
from typing import Any
from unittest.mock import Mock, call

import pytest
from pydantic import BaseModel
from yaml import YAMLError

from workflow_pipeline.prepare.output_config import FilteredOutputConfig
from workflow_pipeline.prepare.pipeline_config import (
    PipelineConfigLoader,
    RawPipelineConfig,
    SourceOverrideConfig,
)
from workflow_pipeline.prepare.config import PrepareSourceSettings
from workflow_pipeline.prepare.sources.jobs import SourceJobFactory
from workflow_pipeline.worker.config import (
    DelegationTTLConfig,
    HostResolutionConfig,
    IPLocationConfig,
    WorkerSourceSettings,
)


def test_config_load_reports_malformed_yaml(tmp_path: Path) -> None:
    """Report the failing file when the YAML parser rejects its syntax."""
    path = tmp_path / "invalid.yaml"
    path.write_text("sources: [\n", encoding="utf-8")
    with pytest.raises(ValueError, match="is not valid YAML") as error:
        PipelineConfigLoader().load(path)
    assert str(path) in str(error.value)
    assert isinstance(error.value.__cause__, YAMLError)


def test_config_load_reports_missing_pyyaml(tmp_path: Path, project_root: Path) -> None:
    """Report the missing parser when loading a config in a fresh interpreter."""
    path = tmp_path / "config.yaml"
    path.write_text("{}\n", encoding="utf-8")
    script = dedent("""\
        import sys
        from pathlib import Path

        sys.modules["yaml"] = None
        from workflow_pipeline.prepare.pipeline_config import PipelineConfigLoader

        try:
            PipelineConfigLoader().load(Path(sys.argv[1]))
        except ValueError as error:
            assert str(error) == "PyYAML is required to load pipeline config files"
        else:
            raise AssertionError("configuration load succeeded without PyYAML")
    """)
    result = subprocess.run(
        [sys.executable, "-EB", "-c", script, str(path)],
        cwd=project_root / "src",
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize(
    "model", [PrepareSourceSettings, WorkerSourceSettings, FilteredOutputConfig, RawPipelineConfig]
)
def test_config_models_declare_extra_field_policy_without_a_shared_base(
    model: type[BaseModel],
) -> None:
    """Verify config models declare extra field policy without a shared base."""
    assert model.__bases__ == (BaseModel,)
    assert model.model_config.get("extra") == "forbid"


@pytest.fixture(name="source_config_payload")
def _source_config_payload() -> dict[str, Any]:
    """Two ordered source entries with shared defaults and a partial override."""
    return {
        "worker": {
            "defaults": {
                "dns_query": {"default_resolvers": [{"resolver": "1.1.1.1"}]},
                "host_resolution": {
                    "retry_attempts": 5,
                    "resolve_www_for_registrable_domain": False,
                },
            },
        },
        "sources": [
            {
                "id": "z-override",
                "input": {"type": "url", "location": "https://example.invalid/override.txt"},
                "settings": {
                    "prepare": {"fetch": {"request_timeout": 12.0}},
                    "worker": {
                        "dns_query": {"default_resolvers": []},
                        "host_resolution": {"retry_attempts": 3},
                    },
                },
            },
            {
                "id": "a-inherit",
                "input": {"type": "file", "location": "inherit.txt"},
            },
        ],
        "prepare": {"defaults": {"fetch": {"request_timeout": 45.0}}},
        "aggregate": {
            "output": {
                "filtered": [{"path": "output/filtered/sample.txt", "format": "plain"}],
                "review": "output/review/sample.csv",
                "unactionable": "output/unactionable/sample.txt",
            },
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
    sources = config["sources"]
    assert len(sources) == 2
    overridden, inherited = sources[0], sources[1]
    assert [overridden["id"], inherited["id"]] == ["z-override", "a-inherit"]
    assert "settings" not in overridden
    assert overridden["fetch"]["request_timeout"] == 12.0
    assert overridden["host_resolution"]["retry_attempts"] == 3
    assert overridden["host_resolution"]["resolve_www_for_registrable_domain"] is False
    assert overridden["dns_query"]["default_resolvers"] == []
    assert inherited["fetch"]["request_timeout"] == 45.0
    assert inherited["host_resolution"]["retry_attempts"] == 5
    assert inherited["host_resolution"]["resolve_www_for_registrable_domain"] is False
    assert inherited["dns_query"]["default_resolvers"] == [
        {"resolver": "1.1.1.1", "weight": None},
    ]


def test_url_source_reader_receives_effective_fetch_timeout(
    source_config_payload: dict[str, Any],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Use the per-source override and inherited timeout when fetching URLs."""
    inherited_url = "https://example.invalid/inherit.txt"
    source_config_payload["sources"][1]["input"] = {
        "type": "url",
        "location": inherited_url,
    }
    http_get = Mock(return_value=Mock(text="example.org\n"))
    monkeypatch.setattr("workflow_pipeline.prepare.sources.jobs.requests.get", http_get)
    config = PipelineConfigLoader().load_payload(
        source_config_payload,
        config_namespace="sample",
        config_path=tmp_path / "sample.yaml",
    )

    jobs = SourceJobFactory().build_jobs(config, source_root=tmp_path)

    assert [job.lines for job in jobs] == [["example.org\n"], ["example.org\n"]]
    assert http_get.call_args_list == [
        call("https://example.invalid/override.txt", timeout=12.0),
        call(inherited_url, timeout=45.0),
    ]


def test_sources_inherit_stage_cache_ttls_independently(
    source_config_payload: dict[str, Any], tmp_path: Path
) -> None:
    """Keep stage TTL defaults and explicit source overrides independent."""
    fallback = source_config_payload["worker"]["defaults"]
    override = source_config_payload["sources"][0]["settings"]["worker"]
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
    sources = config["sources"]
    assert len(sources) == 2
    overridden, inherited = sources[0], sources[1]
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
        ({"worker_runtime": {}}, "worker_runtime"),
        ({"worker": {"runtime": {"cache": {}}}}, r"worker\.runtime\.cache"),
        ({"domain_processing": {"sources": []}}, "domain_processing"),
        ({"output": {}}, "output"),
        ({"manual_inputs": {}}, "manual_inputs"),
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


@pytest.mark.parametrize(
    ("stage", "wrong_field"), [("prepare", "dns_query"), ("worker", "fetch")],
)
def test_defaults_reject_fields_owned_by_another_stage(
    source_config_payload: dict[str, Any], tmp_path: Path, stage: str, wrong_field: str,
) -> None:
    """Validate per-source defaults under the stage that owns them."""
    source_config_payload[stage]["defaults"][wrong_field] = {}
    with pytest.raises(ValueError, match=rf"^{stage}\.defaults\.{wrong_field}:"):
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
    ("model", "field_name"),
    [
        (PrepareSourceSettings, "fetch"),
        (WorkerSourceSettings, "dns_query"),
        (WorkerSourceSettings, "delegation"),
        (WorkerSourceSettings, "host_resolution"),
        (WorkerSourceSettings, "ip_location"),
    ],
)
def test_stage_defaults_reject_explicit_null_mapping_sections(
    model: type[BaseModel], field_name: str,
) -> None:
    """Stage default sections must be mappings when explicitly supplied."""
    with pytest.raises(ValueError):
        model.model_validate({field_name: None})


@pytest.mark.parametrize(
    ("stage", "field_name"),
    [
        ("prepare", "fetch"),
        ("worker", "dns_query"),
        ("worker", "delegation"),
        ("worker", "host_resolution"),
        ("worker", "ip_location"),
    ],
)
def test_source_overrides_reject_explicit_null_mapping_sections(
    stage: str, field_name: str,
) -> None:
    """Optional source override sections must be omitted or mappings."""
    with pytest.raises(ValueError, match=rf"settings\.{stage}\.{field_name}"):
        SourceOverrideConfig.model_validate(
            {
                "id": "source",
                "input": {"type": "file", "location": "source.txt"},
                "settings": {stage: {field_name: None}},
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
    [
        (None, "valid dictionary"),
        ({"prepare": None}, r"settings\.prepare"),
        ({"worker": None}, r"settings\.worker"),
        ({"fetch": {}}, r"settings\.fetch"),
        ({"dns_query": {}}, r"settings\.dns_query"),
        ({"worker": {"runtime": {}}}, r"settings\.worker\.runtime"),
        ({"prepare": {"manual_inputs": {}}}, r"settings\.prepare\.manual_inputs"),
        ({"unexpected": {}}, r"settings\.unexpected"),
    ],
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
