"""Aggregate batch coordination owner."""

from __future__ import annotations

import dataclasses
import json
import logging
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from workflow_pipeline.aggregate.invariants import DuplicateOutputInvariantError
from workflow_pipeline.aggregate.output_merge import AggregateOutputMerger
from workflow_pipeline.aggregate.readiness import (
    AggregateReadinessChecker,
    VerifiedAggregateInputs,
)
from workflow_pipeline.aggregate.review import ReviewRowProjector
from workflow_pipeline.pipeline_run.paths import (
    DEBUG_ARTIFACTS_DIR,
    PathLayout,
    WorkflowStatePathLayout,
)
from workflow_pipeline.prepare.prepare_to_aggregate_manifest import (
    PrepareAggregateManifest,
)
from workflow_pipeline.worker.cache.repository import merge_worker_caches
from workflow_pipeline.worker.worker_to_aggregate_manifest import (
    WorkerAggregateManifest,
    worker_review_facts,
)

logger = logging.getLogger(__name__)


def _relative_workflow_paths() -> WorkflowStatePathLayout:
    """Return repo-relative workflow path ownership."""
    return PathLayout(Path(".")).workflow_state


@dataclasses.dataclass
class AggregateRunnerServices:
    """Collaborators used by aggregate batch execution."""

    readiness_checker: AggregateReadinessChecker = dataclasses.field(
        default_factory=AggregateReadinessChecker
    )
    output_merger: AggregateOutputMerger = dataclasses.field(
        default_factory=AggregateOutputMerger
    )


@dataclasses.dataclass(frozen=True)
class AggregateFailureContext:
    """Shared context for aggregate failure handling."""

    batch_id: str
    state_root: Path
    final_output_paths: dict[str, Path]
    worker_manifests: list[WorkerAggregateManifest]


class AggregateBatchRunner:
    """Coordinate aggregate readiness, output merge, cache merge, logs, and markers."""

    def __init__(self, services: AggregateRunnerServices | None = None) -> None:
        self.services = services or AggregateRunnerServices()

    def run(
        self,
        *,
        batch_id: str,
        state_root: Path,
    ) -> dict[str, Any]:
        """Aggregate one fully completed batch from restored handoff files."""
        readiness, inputs = self.services.readiness_checker.check(
            batch_id, state_root=state_root
        )
        if readiness["state"] == "ready_failed":
            return {
                "state": "failed",
                "batch_id": batch_id,
                "failed_workers": readiness["failed_workers"],
                "failure_reason": "one or more workers failed; aggregate was not run",
            }
        if inputs is None:
            return readiness
        prepare_manifest = inputs.prepare_manifest
        spec = prepare_manifest.aggregate_output_spec
        layout = PathLayout(state_root)
        publish = layout.output.publish_worktree_root()
        final_output_paths = {
            "review": publish / spec.review,
            "unactionable": publish / spec.unactionable,
            "audit": state_root
            / DEBUG_ARTIFACTS_DIR
            / "runtime"
            / "raw"
            / f"{prepare_manifest.config_name}.jsonl",
            "cache": layout.workflow_state.runtime_cache_path(),
        }
        filtered = [(publish / item.path, item.format) for item in spec.filtered]
        worker_manifests = inputs.worker_manifests
        self._log_start(
            batch_id=batch_id,
            readiness=readiness,
            prepare_manifest=prepare_manifest,
        )
        try:
            self._write_outputs(inputs, final_output_paths, filtered)
        except DuplicateOutputInvariantError as exc:
            return self.handle_duplicate_output(
                exc=exc,
                context=AggregateFailureContext(
                    batch_id=batch_id,
                    state_root=state_root,
                    final_output_paths=final_output_paths,
                    worker_manifests=worker_manifests,
                ),
            )
        cache_merge_summary = self.merge_cache(
            batch_id=batch_id,
            worker_manifests=worker_manifests,
            target_path=final_output_paths["cache"],
        )
        self._log_output_summaries(
            batch_id=batch_id,
            final_output_paths=final_output_paths,
            filtered_output_paths=[path for path, _ in filtered],
        )
        self._cleanup_worker_state(batch_id=batch_id, state_root=state_root)

        logger.info(
            "Aggregate completed batch %s with %s worker results",
            batch_id,
            len(worker_manifests),
        )
        return {
            "state": "aggregated",
            "cache_merge_summary": cache_merge_summary,
            "final_output_paths": {
                "filtered": [
                    item.path
                    for item in prepare_manifest.aggregate_output_spec.filtered
                ],
                "unactionable": prepare_manifest.aggregate_output_spec.unactionable,
                "review": prepare_manifest.aggregate_output_spec.review,
            },
            "final_state_paths": {
                "cache": final_output_paths["cache"].relative_to(state_root).as_posix(),
            },
            "final_debug_paths": {
                "raw_audit": final_output_paths["audit"]
                .relative_to(state_root)
                .as_posix(),
            },
        }

    def _write_outputs(
        self,
        inputs: VerifiedAggregateInputs,
        final_output_paths: dict[str, Path],
        filtered: list[tuple[Path, str]],
    ) -> None:
        prepare_manifest = inputs.prepare_manifest
        worker_manifests = inputs.worker_manifests
        output_merger = self.services.output_merger
        input_domain_routes = output_merger.validate_worker_results(
            inputs.source_items,
            prepare_manifest.manually_added_domains,
            worker_manifests,
        )
        unactionable_domains = output_merger.unactionable_input_domains(
            input_domain_routes
        )
        eligible_items = output_merger.eligible_source_items(
            inputs.source_items, input_domain_routes
        )
        eligible_manual_hosts = output_merger.eligible_manual_hosts(
            prepare_manifest.manually_added_domains, input_domain_routes
        )
        for filtered_output in filtered:
            output_merger.write_filtered_source_items(
                eligible_items, eligible_manual_hosts, filtered_output
            )
        self.services.output_merger.merge_host_value_payloads(
            [("input_domain_results", unactionable_domains)],
            final_output_paths["unactionable"],
        )
        self.services.output_merger.merge_audit_payloads(
            [
                *[
                    (
                        manifest.worker_id,
                        [
                            *manifest.registrable_domain_results,
                            *manifest.input_domain_results,
                        ],
                    )
                    for manifest in worker_manifests
                ],
                ("prepare", prepare_manifest.preparation_terminal_rows),
            ],
            final_output_paths["audit"],
        )
        self.services.output_merger.merge_review_payloads(
            [
                *[
                    (
                        manifest.worker_id,
                        ReviewRowProjector().project_many(
                            worker_review_facts(manifest)
                        ),
                    )
                    for manifest in worker_manifests
                ],
                (
                    "prepare",
                    ReviewRowProjector().project_many(
                        row
                        for row in prepare_manifest.preparation_terminal_rows
                        if row["route"] == "review"
                    ),
                ),
            ],
            final_output_paths["review"],
        )

    def handle_duplicate_output(
        self,
        *,
        exc: DuplicateOutputInvariantError,
        context: AggregateFailureContext,
    ) -> dict[str, Any]:
        """Materialize aggregate failure state for duplicate output conflicts."""
        cache_merge_summary = self.merge_cache(
            batch_id=context.batch_id,
            worker_manifests=context.worker_manifests,
            target_path=context.final_output_paths["cache"],
        )
        failure_payload = {
            "batch_id": context.batch_id,
            "failed_status_count": 0,
            "written_at": utc_now(),
            "failure_reason": str(exc),
            "duplicate_output": {
                "output_kind": exc.output_kind,
                "duplicate_key": exc.duplicate_key,
                "context": exc.context,
            },
        }
        self._write_json(
            context.state_root
            / _relative_workflow_paths()
            .aggregate_failed_marker_path(batch_id=context.batch_id)
            .relative_to(Path(".")),
            failure_payload,
        )
        logger.error(
            "Aggregate duplicate invariant for batch %s: %s", context.batch_id, exc
        )
        return {
            "state": "failed",
            "failed_statuses": [],
            "failure_reason": str(exc),
            "cache_merge_summary": cache_merge_summary,
            "duplicate_output": {
                "output_kind": exc.output_kind,
                "duplicate_key": exc.duplicate_key,
                "context": exc.context,
            },
        }

    def merge_cache(
        self,
        *,
        batch_id: str,
        worker_manifests: list[WorkerAggregateManifest],
        target_path: Path,
    ) -> dict[str, Any]:
        """Merge worker cache payloads and log the aggregate summary."""
        cache_merge_summary = merge_worker_caches(
            (manifest.cache for manifest in worker_manifests),
            target_path=target_path,
        )
        logger.info(
            "Aggregate cache merge for batch %s: candidates=%d merged=%d "
            "missing=%d invalid=%d final=%s",
            batch_id,
            cache_merge_summary["candidate_cache_count"],
            cache_merge_summary["merged_cache_count"],
            cache_merge_summary["missing_cache_count"],
            cache_merge_summary["invalid_cache_count"],
            cache_merge_summary["final_cache_path"],
        )
        return cache_merge_summary

    def _cleanup_worker_state(self, *, batch_id: str, state_root: Path) -> None:
        workflow_paths = PathLayout(state_root).workflow_state
        cleanup_paths = [
            workflow_paths.batch_root(batch_id=batch_id),
            workflow_paths.worker_state_batch_root(batch_id=batch_id),
            workflow_paths.worker_result_batch_root(batch_id=batch_id),
        ]
        for cleanup_path in cleanup_paths:
            if cleanup_path.exists():
                shutil.rmtree(cleanup_path)

    def _log_start(
        self,
        *,
        batch_id: str,
        readiness: dict[str, Any],
        prepare_manifest: PrepareAggregateManifest,
    ) -> None:
        logger.debug(
            "Aggregate batch %s starting with readiness=%s derived_paths=%s",
            batch_id,
            readiness["state"],
            json.dumps(
                {
                    "final_filtered_paths": [
                        item.path
                        for item in prepare_manifest.aggregate_output_spec.filtered
                    ],
                    "final_unactionable_path": (
                        prepare_manifest.aggregate_output_spec.unactionable
                    ),
                    "final_review_path": prepare_manifest.aggregate_output_spec.review,
                    "preparation_review_row_count": sum(
                        row["route"] == "review"
                        for row in prepare_manifest.preparation_terminal_rows
                    ),
                    "preparation_terminal_row_count": len(
                        prepare_manifest.preparation_terminal_rows
                    ),
                },
                sort_keys=True,
            ),
        )

    def _log_output_summaries(
        self,
        *,
        batch_id: str,
        final_output_paths: dict[str, Path],
        filtered_output_paths: list[Path],
    ) -> None:
        logger.debug(
            "Aggregate output summaries for batch %s: %s",
            batch_id,
            json.dumps(
                {
                    "final_filtered": [
                        self._path_debug_summary(path) for path in filtered_output_paths
                    ],
                    "final_unactionable": self._path_debug_summary(
                        final_output_paths["unactionable"]
                    ),
                    "final_review": self._path_debug_summary(
                        final_output_paths["review"]
                    ),
                    "final_audit": self._path_debug_summary(
                        final_output_paths["audit"]
                    ),
                    "final_cache": self._path_debug_summary(
                        final_output_paths["cache"]
                    ),
                },
                sort_keys=True,
            ),
        )

    def _path_debug_summary(self, path: Path) -> dict[str, Any]:
        summary: dict[str, Any] = {"path": path.as_posix(), "exists": path.exists()}
        if not path.exists():
            return summary
        if path.is_dir():
            summary["kind"] = "directory"
            return summary
        summary["kind"] = "file"
        summary["bytes"] = path.stat().st_size
        if path.suffix in {".txt", ".jsonl", ".csv", ".log", ".json"}:
            with path.open("r", encoding="utf-8") as handle:
                summary["line_count"] = sum(1 for _ in handle)
        return summary

    def _write_json(self, path: Path, payload: dict[str, Any]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(payload, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )


def utc_now() -> str:
    """Return an ISO-8601 UTC timestamp."""
    return datetime.now(timezone.utc).isoformat()


def aggregate_batch(
    *,
    batch_id: str,
    state_root: Path,
) -> dict[str, Any]:
    """Run aggregate batch execution."""
    return AggregateBatchRunner().run(
        batch_id=batch_id,
        state_root=state_root,
    )
