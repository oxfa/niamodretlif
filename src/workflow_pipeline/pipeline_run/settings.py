"""Batch identity and worker roster inputs for the stage CLI."""

from __future__ import annotations

def default_worker_ids(worker_count: int) -> list[str]:
    """Return stable worker identities for one configured worker slot count."""
    if worker_count < 1:
        raise ValueError("worker_count must be at least 1")
    return [f"worker-{index:02d}" for index in range(1, worker_count + 1)]
