"""Paths for a worker's execution state and independent diagnostics."""

from pathlib import Path

from workflow_pipeline.pipeline_run.paths import DEBUG_ARTIFACTS_DIR, PathLayout


def worker_work_root(state_root: Path, *, batch_id: str, worker_id: str) -> Path:
    return (
        PathLayout(state_root).workflow_state.worker_state_batch_root(batch_id=batch_id)
        / worker_id
    )


def worker_cache_path(state_root: Path, *, batch_id: str, worker_id: str) -> Path:
    return (
        worker_work_root(state_root, batch_id=batch_id, worker_id=worker_id)
        / "cache"
        / "check-cache.sqlite3"
    )


def worker_log_path(state_root: Path, *, batch_id: str, worker_id: str) -> Path:
    return (
        state_root
        / DEBUG_ARTIFACTS_DIR
        / "workers"
        / batch_id
        / worker_id
        / "logs"
        / f"{worker_id}.log"
    )


def worker_cache_log_path(state_root: Path, *, batch_id: str, worker_id: str) -> Path:
    return worker_log_path(
        state_root, batch_id=batch_id, worker_id=worker_id
    ).with_name("cache.log")
