"""Worker workflow-step execution owner."""

from __future__ import annotations

import asyncio
import dataclasses
import logging
import os
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from workflow_pipeline.worker.assignment_manifest import (
    InvalidWorkerConcurrency,
    PreparedRuntimeMetadata,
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


def run_prepared_pipeline(
    runtime_config: dict[str, Any],
    *,
    prepared_metadata: PreparedRuntimeMetadata,
    max_runtime_seconds: float | None = None,
) -> WorkerDomainResultsEnvelope:
    """Run one workflow-owned runtime payload from a prepared pipeline-run manifest."""
    return asyncio.run(
        run_prepared_pipeline_async(
            runtime_config,
            max_runtime_seconds=max_runtime_seconds,
            prepared_metadata=prepared_metadata,
        )
    )


class WorkerBatchRunner:
    """Run one prepared worker manifest and return the workflow payload."""

    def run(self, request: WorkerRunRequest) -> dict[str, Any]:
        """Process one assignment and publish its terminal outcome."""
        assignment = request.assignment.absolute()
        handoff = request.result_output.absolute()
        cache = request.worker_cache.absolute()
        cache_files = [cache, Path(f"{cache}-wal"), Path(f"{cache}-shm")]
        worker_id = None
        snapshot_digest = None
        published_handoff = None
        reason = None
        recording_error = None
        try:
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
            with self._suppress_credential_debug_logs():
                manifest = load_prepare_worker_assignment(assignment)
                snapshot_digest = manifest.public_suffix_snapshot.sha256
                worker_id = manifest.worker_id
                runtime = {
                    "config_name": manifest.runtime_spec.config_name,
                    "cache": {"cache_file": str(cache)},
                    "runtime": manifest.runtime_spec.runtime.model_dump(mode="json"),
                }
                results = run_prepared_pipeline(
                    runtime,
                    max_runtime_seconds=request.max_runtime_seconds,
                    prepared_metadata=manifest.prepared_metadata,
                )
                terminal = WorkerAggregateManifest(
                    worker_id=worker_id,
                    conclusion="success",
                    public_suffix_snapshot_sha256=snapshot_digest,
                    registrable_domain_results=results.registrable_domain_results,
                    input_domain_results=results.input_domain_results,
                    cache=snapshot_worker_cache(cache),
                )
            published_handoff = write_worker_aggregate_manifest(terminal, handoff)
        except Exception as exc:
            if isinstance(exc, InvalidWorkerConcurrency):
                worker_id = exc.worker_id
                snapshot_digest = exc.public_suffix_snapshot_sha256
            if isinstance(exc, asyncio.TimeoutError):
                reason = f"pipeline exceeded max runtime seconds: {request.max_runtime_seconds}"
            else:
                reason = self._redact_error_reason(
                    str(exc).strip() or exc.__class__.__name__
                )
            log.error("Worker failed: %s", reason)
            if worker_id is not None and snapshot_digest is not None:
                try:
                    published_handoff = write_worker_aggregate_manifest(
                        WorkerAggregateManifest(
                            worker_id=worker_id,
                            conclusion="failure",
                            failure_reason=reason,
                            public_suffix_snapshot_sha256=snapshot_digest,
                        ),
                        handoff,
                    )
                except (OSError, ValueError) as write_error:
                    recording_error = self._redact_error_reason(str(write_error))
                    log.error(
                        "Worker %s could not record its terminal result: %s",
                        worker_id,
                        recording_error,
                    )
        return {
            "worker_id": worker_id,
            "overall_conclusion": "failure" if reason else "success",
            "error_reason": reason,
            "handoff_path": request.result_output.as_posix() if published_handoff is not None else None,
            "handoff_recording_error": recording_error,
        }

    @staticmethod
    def _redact_error_reason(reason: str) -> str:
        """Remove configured IP-location credentials from worker failure text."""
        redacted = reason
        env_token = os.environ.get("IP_LOCATION_IPINFO_TOKEN", "").strip()
        if env_token:
            redacted = redacted.replace(env_token, "[REDACTED]")
        return redacted

    @contextmanager
    def _suppress_credential_debug_logs(self) -> Iterator[None]:
        """Suppress request-target debug messages during Worker execution."""
        pool_logger = logging.getLogger("urllib3.connectionpool")
        pool_level = pool_logger.level
        try:
            # Request targets in urllib3 debug logs can contain IPinfo credentials.
            pool_logger.setLevel(max(logging.INFO, pool_logger.getEffectiveLevel()))
            yield
        finally:
            pool_logger.setLevel(pool_level)


