"""Focused checks for the canonical source-blind runtime payload."""

from __future__ import annotations

from collections import Counter
from copy import deepcopy
from pathlib import Path
from typing import Any

import pytest

from tests.support.runtime_stage_support import runtime_stage_settings

from workflow_pipeline.worker.runtime.config_validation import (
    validate_worker_runtime_payload,
)


def _runtime_payload() -> dict[str, object]:
    return {
        "config_name": "worker",
        "cache": {
            "cache_file": "/state/cache.sqlite",
            "baseline_cache_file": "",
        },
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
        "output_spec": {
            "result_root": "/state/publish",
            "unactionable": "/state/unactionable-input-domains/worker.txt",
            "review": "/state/review-results-by-input-domain/worker.csv",
            "domain_results": "/state/domain-results.jsonl",
            "cache": "/state/cache.sqlite",
        },
        "debug_log_path": "/state/worker.log",
    }


def test_runtime_payload_accepts_exact_canonical_shape() -> None:
    """Runtime payload accepts exact canonical shape."""
    validate_worker_runtime_payload(_runtime_payload())


@pytest.mark.parametrize("field", ["sources", "unexpected_extra"])
def test_runtime_payload_rejects_unknown_fields(field: str) -> None:
    """Runtime payload rejects unknown fields."""
    payload = _runtime_payload()
    payload[field] = []

    with pytest.raises(ValueError, match="worker runtime payload fields mismatch"):
        validate_worker_runtime_payload(payload)


def test_runtime_payload_rejects_unknown_output_path() -> None:
    """Runtime payload rejects unknown output path."""
    payload = deepcopy(_runtime_payload())
    payload["output_spec"]["terminal_rows"] = "/state/terminal.yaml"  # type: ignore[index]

    with pytest.raises(ValueError, match="output_spec fields mismatch"):
        validate_worker_runtime_payload(payload)


def test_executor_reads_validated_runtime_sections_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from workflow_pipeline.prepare.prepare_to_worker_manifest import PreparedRuntimeMetadata
    from workflow_pipeline.worker.runtime import config_validation
    from workflow_pipeline.worker.runtime.executor import PipelineExecutor

    counts: Counter[str] = Counter()
    original_mapping_payload = config_validation.mapping_payload

    def observe_mapping(value: Any, *, path: str) -> dict[str, Any]:
        counts[path] += 1
        return original_mapping_payload(value, path=path)

    monkeypatch.setattr(config_validation, "mapping_payload", observe_mapping)
    payload = _runtime_payload()
    payload["cache"] = {"cache_file": str(tmp_path / "cache.sqlite"), "baseline_cache_file": ""}
    metadata = PreparedRuntimeMetadata.model_validate({
        "profiles": {"delegation": [], "host_resolution": [], "ip_location": []},
        "delegation_roots": {},
    })
    executor = PipelineExecutor(payload, prepared_metadata=metadata)
    try:
        assert counts["cache"] == 1
        assert counts["runtime.stage_concurrency"] == 1
    finally:
        executor.close()
