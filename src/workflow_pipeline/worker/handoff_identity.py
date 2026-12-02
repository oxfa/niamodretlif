"""Identity rules for the pipeline's JSON handoffs."""

import re

CONFIG_NAMESPACE_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
NUMBERED_WORKER_ID = re.compile(r"worker-[0-9]+")


def require_numbered_worker_id(worker_id: str) -> None:
    """Require the ID format used by the Worker roster and handoff filenames."""
    if NUMBERED_WORKER_ID.fullmatch(worker_id) is None:
        raise ValueError(f"invalid worker ID: {worker_id!r}")
