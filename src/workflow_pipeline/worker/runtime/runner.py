"""Worker workflow-step execution owner."""

from __future__ import annotations

import asyncio
import dataclasses
import logging
import os
import shutil
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from workflow_pipeline.pipeline_run.paths import PathLayout
from workflow_pipeline.prepare.prepare_to_worker_manifest import (
    PreparedRuntimeMetadata,
    load_prepare_worker_manifest_for_worker,
)
from workflow_pipeline.worker.cache.repository import snapshot_worker_cache
from workflow_pipeline.worker.paths import (
    worker_cache_path,
    worker_log_path,
    worker_work_root,
)
from workflow_pipeline.worker.runtime.executor import run_prepared_pipeline_async
from workflow_pipeline.worker.worker_to_aggregate_manifest import (
    WorkerAggregateManifest,
    WorkerDomainResultsEnvelope,
    worker_aggregate_handoff_path,
    write_worker_aggregate_manifest,
)

log = logging.getLogger(__name__)


@dataclasses.dataclass(frozen=True)
class WorkerRunRequest:
    """Inputs needed to run one prepared worker manifest."""

    batch_id: str
    worker_id: str
    source_root: Path
    state_root: Path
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
        state_root = request.state_root.resolve()
        batch_id, worker_id = request.batch_id, request.worker_id
        handoff = worker_aggregate_handoff_path(
            batch_id=batch_id,
            worker_id=worker_id,
            state_root=state_root,
        )
        log_path = worker_log_path(state_root, batch_id=batch_id, worker_id=worker_id)
        work_root = worker_work_root(state_root, batch_id=batch_id, worker_id=worker_id)
        cache = worker_cache_path(state_root, batch_id=batch_id, worker_id=worker_id)
        reason = None
        recording_error = None
        try:
            handoff.unlink(missing_ok=True)
            with self._capture_root_logs_to_file(log_path):
                manifest = load_prepare_worker_manifest_for_worker(
                    batch_id=batch_id,
                    worker_id=worker_id,
                    state_root=state_root,
                )
                if work_root.exists():
                    shutil.rmtree(work_root)
                runtime = {
                    "config_name": manifest.runtime_spec.config_name,
                    "cache": {
                        "cache_file": str(cache),
                        "baseline_cache_file": str(
                            PathLayout(
                                request.source_root.resolve()
                            ).workflow_state.runtime_cache_path()
                        ),
                    },
                    "runtime": manifest.runtime_spec.runtime.model_dump(mode="json"),
                    "debug_log_path": str(log_path),
                }
                with self._pushd(work_root):
                    results = run_prepared_pipeline(
                        runtime,
                        max_runtime_seconds=request.max_runtime_seconds,
                        prepared_metadata=manifest.prepared_metadata,
                    )
                terminal = WorkerAggregateManifest(
                    batch_id=batch_id,
                    worker_id=worker_id,
                    conclusion="success",
                    registrable_domain_results=results.registrable_domain_results,
                    input_domain_results=results.input_domain_results,
                    cache=snapshot_worker_cache(cache),
                )
            write_worker_aggregate_manifest(terminal, state_root=state_root)
        except Exception as exc:
            if isinstance(exc, asyncio.TimeoutError):
                reason = f"pipeline exceeded max runtime seconds: {request.max_runtime_seconds}"
            else:
                reason = self._redact_error_reason(
                    str(exc).strip() or exc.__class__.__name__
                )
            log.error("Worker %s failed: %s", worker_id, reason)
            self._append_worker_log_best_effort(log_path, reason)
            try:
                write_worker_aggregate_manifest(
                    WorkerAggregateManifest(
                        batch_id=batch_id,
                        worker_id=worker_id,
                        conclusion="failure",
                        failure_reason=reason,
                    ),
                    state_root=state_root,
                )
            except (OSError, ValueError) as write_error:
                recording_error = self._redact_error_reason(str(write_error))
                log.error(
                    "Worker %s could not record its terminal result: %s",
                    worker_id,
                    recording_error,
                )
        return {
            "batch_id": batch_id,
            "worker_id": worker_id,
            "overall_conclusion": "failure" if reason else "success",
            "error_reason": reason,
            "handoff_path": handoff.relative_to(state_root).as_posix()
            if recording_error is None
            else None,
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

    @staticmethod
    def _append_worker_log_best_effort(log_path: Path, message: str) -> None:
        """Append a failure detail when root-log capture could not be established."""
        try:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            with log_path.open("a", encoding="utf-8") as log_file:
                log_file.write(message.rstrip() + "\n")
        except OSError as exc:
            logging.getLogger(__name__).error(
                "Could not append worker diagnostic log %s: %s",
                log_path,
                str(exc).strip() or exc.__class__.__name__,
            )

    @contextmanager
    def _pushd(self, path: Path) -> Iterator[None]:
        original = Path.cwd()
        path.mkdir(parents=True, exist_ok=True)
        os.chdir(path)
        try:
            yield
        finally:
            os.chdir(original)

    @contextmanager
    def _capture_root_logs_to_file(self, log_path: Path) -> Iterator[None]:
        """Mirror root-logger output into one worker log file during execution."""
        log_path.parent.mkdir(parents=True, exist_ok=True)
        root_logger = logging.getLogger()
        file_handler = logging.FileHandler(log_path, mode="w", encoding="utf-8")
        if root_logger.handlers:
            template_handler = root_logger.handlers[0]
            file_handler.setLevel(template_handler.level)
            if template_handler.formatter is not None:
                file_handler.setFormatter(template_handler.formatter)
        else:
            file_handler.setLevel(root_logger.level)
            file_handler.setFormatter(
                logging.Formatter(
                    "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
                    datefmt="%Y-%m-%d %H:%M:%S",
                )
            )
        root_logger.addHandler(file_handler)
        try:
            yield
        finally:
            file_handler.flush()
            root_logger.removeHandler(file_handler)
            file_handler.close()


def run_worker(
    *,
    batch_id: str,
    worker_id: str,
    source_root: Path,
    state_root: Path,
    max_runtime_seconds: float | None = None,
) -> dict[str, Any]:
    """Run one prepared worker from the workflow command layer."""
    return WorkerBatchRunner().run(
        WorkerRunRequest(
            batch_id=batch_id,
            worker_id=worker_id,
            source_root=source_root,
            state_root=state_root,
            max_runtime_seconds=max_runtime_seconds,
        )
    )
