"""Worker workflow-step execution owner."""

from __future__ import annotations

import asyncio
import dataclasses
import logging
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from workflow_pipeline.worker.assignment_manifest import (
    InvalidWorkerConcurrency,
    PreparedRuntimeMetadata,
    PrepareWorkerManifest,
    load_prepare_worker_assignment,
)
from workflow_pipeline.worker.cache.repository import snapshot_worker_cache
from workflow_pipeline.worker.runtime.executor import run_prepared_pipeline_async
from workflow_pipeline.worker.worker_to_aggregate_manifest import (
    WorkerAggregateManifest,
    WorkerDomainResultsEnvelope,
    write_worker_aggregate_manifest,
)

log = logging.getLogger(__name__)


@dataclasses.dataclass(frozen=True)
class WorkerRunRequest:
    """Inputs needed to run one prepared worker manifest."""

    assignment: Path
    result_output: Path
    worker_cache: Path
    max_runtime_seconds: float | None = None


async def _run_assignment_pipeline(
    runtime_config: dict[str, Any],
    *,
    prepared_metadata: PreparedRuntimeMetadata,
    max_runtime_seconds: float | None = None,
) -> WorkerDomainResultsEnvelope:
    """Translate pipeline task failures at the Worker handoff boundary."""
    (outcome,) = await asyncio.gather(
        run_prepared_pipeline_async(
            runtime_config,
            max_runtime_seconds=max_runtime_seconds,
            prepared_metadata=prepared_metadata,
        ),
        return_exceptions=True,
    )
    if isinstance(outcome, WorkerDomainResultsEnvelope):
        return outcome
    if isinstance(outcome, TimeoutError) or not isinstance(outcome, Exception):
        raise outcome
    raise RuntimeError(str(outcome).strip() or type(outcome).__name__) from outcome


def _prepare_worker_paths(assignment: Path, handoff: Path, cache: Path) -> None:
    cache_files = [cache, Path(f"{cache}-wal"), Path(f"{cache}-shm")]
    destinations = {handoff.resolve(), *(path.resolve() for path in cache_files)}
    if assignment.resolve() in destinations or len(destinations) != 1 + len(cache_files):
        raise ValueError("Worker input and output paths must be distinct")
    handoff.unlink(missing_ok=True)
    if assignment.is_symlink():
        raise ValueError(f"symlink in Worker handoff: {assignment}")
    if assignment.is_file():
        unexpected = set(assignment.parent.iterdir()) - {assignment}
        if unexpected:
            raise ValueError(f"unexpected Worker input files: {sorted(unexpected)}")


def _complete_assignment(
    manifest: PrepareWorkerManifest, cache: Path, *, timeout: float | None,
) -> WorkerAggregateManifest:
    runtime = {
        "config_name": manifest.runtime_spec.config_name,
        "cache": {"cache_file": str(cache)},
        "runtime": manifest.runtime_spec.runtime.model_dump(mode="json"),
    }
    results = asyncio.run(
        _run_assignment_pipeline(
            runtime, max_runtime_seconds=timeout, prepared_metadata=manifest.prepared_metadata,
        )
    )
    return WorkerAggregateManifest(
        worker_id=manifest.worker_id,
        conclusion="success",
        public_suffix_snapshot_sha256=manifest.public_suffix_snapshot.sha256,
        registrable_domain_results=results.registrable_domain_results,
        input_domain_results=results.input_domain_results,
        cache=snapshot_worker_cache(cache),
    )


def _record_worker_failure(
    handoff: Path, worker: tuple[str, str], reason: str,
) -> tuple[Path | None, str | None]:
    worker_id, digest = worker
    try:
        recorded = write_worker_aggregate_manifest(
            WorkerAggregateManifest(
                worker_id=worker_id,
                conclusion="failure",
                failure_reason=reason,
                public_suffix_snapshot_sha256=digest,
            ),
            handoff,
        )
    except (OSError, ValueError) as error:
        recording_error = _redact_error_reason(str(error))
        log.error("Worker %s could not record its terminal result: %s", worker_id, recording_error)
        return None, recording_error
    return recorded, None


def run_worker(request: WorkerRunRequest) -> dict[str, Any]:
    """Process an assignment and write the terminal result when possible."""
    assignment = request.assignment.absolute()
    handoff = request.result_output.absolute()
    cache = request.worker_cache.absolute()
    worker = None
    published_handoff = None
    reason = None
    recording_error = None
    try:
        _prepare_worker_paths(assignment, handoff, cache)
        with _suppress_credential_debug_logs():
            manifest = load_prepare_worker_assignment(assignment)
            worker = (manifest.worker_id, manifest.public_suffix_snapshot.sha256)
            terminal = _complete_assignment(manifest, cache, timeout=request.max_runtime_seconds)
        published_handoff = write_worker_aggregate_manifest(terminal, handoff)
    except (OSError, ValueError, RuntimeError, sqlite3.Error, MemoryError) as exc:
        if isinstance(exc, InvalidWorkerConcurrency):
            worker = (exc.worker_id, exc.public_suffix_snapshot_sha256)
        if isinstance(exc, TimeoutError):
            reason = f"pipeline exceeded max runtime seconds: {request.max_runtime_seconds}"
        else:
            reason = _redact_error_reason(str(exc).strip() or type(exc).__name__)
        log.error("Worker failed: %s", reason)
        if worker is not None:
            published_handoff, recording_error = _record_worker_failure(handoff, worker, reason)
    return {
        "worker_id": worker[0] if worker is not None else None,
        "overall_conclusion": "failure" if reason else "success",
        "error_reason": reason,
        "handoff_path": (
            request.result_output.as_posix() if published_handoff is not None else None
        ),
        "handoff_recording_error": recording_error,
    }


def _redact_error_reason(reason: str) -> str:
    """Remove configured IP-location credentials from worker failure text."""
    redacted = reason
    env_token = os.environ.get("IP_LOCATION_IPINFO_TOKEN", "").strip()
    if env_token:
        redacted = redacted.replace(env_token, "[REDACTED]")
    return redacted

@contextmanager
def _suppress_credential_debug_logs() -> Iterator[None]:
    """Suppress request-target debug messages during Worker execution."""
    pool_logger = logging.getLogger("urllib3.connectionpool")
    pool_level = pool_logger.level
    try:
        # Request targets in urllib3 debug logs can contain IPinfo credentials.
        pool_logger.setLevel(max(logging.INFO, pool_logger.getEffectiveLevel()))
        yield
    finally:
        pool_logger.setLevel(pool_level)
