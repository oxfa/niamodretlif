"""Focused checks for the canonical source-blind runtime payload."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from tests.support.runtime_stage_support import runtime_stage_settings
from workflow_pipeline.worker.assignment_manifest import (
    PreparedRuntimeMetadata,
)
from workflow_pipeline.worker.runtime import config_validation
from workflow_pipeline.worker.runtime.config_validation import (
    validate_worker_runtime_payload,
)
from workflow_pipeline.worker.runtime.executor import PipelineExecutor


def _runtime_payload() -> dict[str, Any]:
    return {
        "config_name": "worker",
        "cache": {"cache_file": "/state/cache.sqlite"},
        "runtime": runtime_stage_settings({
            "enabled": True,
            "delegation_enabled": True,
            "host_resolution_enabled": True,
            "supervisor_interval_seconds": 1.0,
            "busy_scale_up_after_seconds": 5.0,
            "idle_scale_down_after_seconds": 5.0,
            "pressure_window_seconds": 5.0,
            "queue_pressure_ratio": 0.8,
            "max_concurrency_multiplier": 4,
            "scale_up_step": 1,
            "scale_down_step": 1,
        }),
    }


def test_runtime_payload_accepts_exact_canonical_shape() -> None:
    """Runtime payload accepts exact canonical shape."""
    validate_worker_runtime_payload(_runtime_payload())


@pytest.mark.parametrize("value", ["1", "1.0", 1.5, True])
def test_direct_runtime_rejects_noninteger_minimum_inputs(value: object) -> None:
    """Verify direct runtime rejects noninteger minimum inputs."""
    payload = _runtime_payload()
    payload["runtime"]["stage_concurrency"]["minimums"]["delegation"] = value

    with pytest.raises(ValueError, match=r"minimums\.delegation"):
        validate_worker_runtime_payload(payload)


def test_runtime_payload_rejects_a_second_cache_path() -> None:
    """Verify runtime payload rejects a second cache path."""
    payload = _runtime_payload()
    payload["cache"] = {
        "cache_file": "/state/cache.sqlite",
        "baseline_cache_file": "/state/previous.sqlite",
    }
    with pytest.raises(ValueError, match="unknown=.*baseline_cache_file"):
        validate_worker_runtime_payload(payload)


@pytest.mark.parametrize(
    ("field", "value"),
    [("sources", []), ("output_spec", {"filtered": "/state/filtered.txt"})],
)
def test_runtime_payload_rejects_source_and_publish_fields(field: str, value: object) -> None:
    """Verify runtime payload rejects source and publish fields."""
    payload = _runtime_payload()
    payload[field] = value

    with pytest.raises(ValueError, match=rf"unknown=\['{field}'\]"):
        validate_worker_runtime_payload(payload)


def test_executor_reads_validated_runtime_sections_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify executor reads validated runtime sections once."""
    counts: Counter[str] = Counter()
    original_mapping_payload = config_validation.mapping_payload

    def observe_mapping(value: Any, *, path: str) -> dict[str, Any]:
        counts[path] += 1
        return original_mapping_payload(value, path=path)

    monkeypatch.setattr(config_validation, "mapping_payload", observe_mapping)
    payload = _runtime_payload()
    payload["cache"] = {"cache_file": str(tmp_path / "cache.sqlite")}
    metadata = PreparedRuntimeMetadata.model_validate({
        "profiles": {"delegation": [], "host_resolution": [], "ip_location": []},
        "registrable_domains": {},
    })
    executor = PipelineExecutor(payload, prepared_metadata=metadata)
    try:
        assert counts["cache"] == 1
        assert counts["runtime.stage_concurrency"] == 1
    finally:
        executor.close()
