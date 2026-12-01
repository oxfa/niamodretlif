"""Batch identity and worker roster inputs for the stage CLI."""

from __future__ import annotations

import re

NUMBERED_WORKER_ID = re.compile(r"worker-[0-9]+")


def require_numbered_worker_id(worker_id: str) -> None:
    """Require the ID format used by the Worker roster and handoff filenames."""
    if NUMBERED_WORKER_ID.fullmatch(worker_id) is None:
        raise ValueError(f"invalid worker ID: {worker_id!r}")


def default_worker_ids(worker_count: int) -> list[str]:
    """Return stable worker identities for one configured worker slot count."""
    if worker_count < 1:
        raise ValueError("worker_count must be at least 1")
    return [f"worker-{index:02d}" for index in range(1, worker_count + 1)]
