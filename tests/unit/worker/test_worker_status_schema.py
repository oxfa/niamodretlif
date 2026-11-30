"""Focused validation for exact worker status and identity fields."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.support.worker_result_support import successful_worker_status

from workflow_pipeline.pipeline_run.handoff_io import write_yaml
from workflow_pipeline.worker.status.store import WorkerStatusStore


def _write_status(tmp_path: Path, value: dict[str, object]) -> Path:
    path = tmp_path / "status.yaml"
    write_yaml(path, value)
    return path


def test_worker_status_accepts_exact_terminal_shape(tmp_path: Path) -> None:
    """Worker status accepts exact terminal shape."""
    path = _write_status(tmp_path, successful_worker_status("batch-1", "worker-1"))

    payload = WorkerStatusStore().read_status(
        path, batch_id="batch-1", worker_id="worker-1"
    )

    assert payload["conclusion"] == "success"


def test_worker_status_rejects_unknown_fields(tmp_path: Path) -> None:
    """Worker status rejects unknown fields."""
    payload = successful_worker_status("batch-1", "worker-1")
    payload["source_id"] = "source"
    path = _write_status(tmp_path, payload)

    with pytest.raises(ValueError, match="invalid worker status fields"):
        WorkerStatusStore().read_status(
            path, batch_id="batch-1", worker_id="worker-1"
        )


def test_worker_status_rejects_identity_mismatch(tmp_path: Path) -> None:
    """Worker status rejects identity mismatch."""
    path = _write_status(tmp_path, successful_worker_status("batch-1", "worker-1"))

    with pytest.raises(ValueError, match="identity mismatch"):
        WorkerStatusStore().read_status(
            path, batch_id="batch-1", worker_id="worker-2"
        )
