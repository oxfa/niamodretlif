"""Aggregate batch coordination owner."""

from __future__ import annotations

import dataclasses
import json
import logging
from collections.abc import Callable
from pathlib import Path
from typing import Any

from workflow_pipeline.aggregate.invariants import DuplicateOutputInvariantError
from workflow_pipeline.aggregate.output_merge import AggregateOutputMerger
from workflow_pipeline.aggregate.readiness import (
    VerifiedAggregateInputs,
    check_aggregate_readiness,
)
from workflow_pipeline.aggregate.review import ReviewRowProjector
from workflow_pipeline.prepare.prepare_to_aggregate_manifest import (
    PrepareAggregateManifest,
)
from workflow_pipeline.worker.cache.repository import merge_worker_caches
from workflow_pipeline.worker.worker_to_aggregate_manifest import (
    WorkerAggregateManifest,
    worker_aggregate_handoff_name,
    worker_review_facts,
)

logger = logging.getLogger(__name__)


@dataclasses.dataclass
class AggregateRunnerServices:
    """Collaborators used by aggregate batch execution."""

    readiness_checker: Callable[
        [Path, Path], tuple[dict[str, Any], VerifiedAggregateInputs | None]
    ] = check_aggregate_readiness
    output_merger: AggregateOutputMerger = dataclasses.field(
        default_factory=AggregateOutputMerger
    )


class AggregateBatchRunner:
    """Coordinate aggregate readiness, output merge, and cache merge."""

    def __init__(self, services: AggregateRunnerServices | None = None) -> None:
        self.services = services or AggregateRunnerServices()

    def run(
        self,
        *,
        prepare_handoff: Path,
        worker_handoffs_dir: Path,
        output_root: Path,
        cache_output: Path,
    ) -> dict[str, Any]:
        """Aggregate downloaded handoffs into the caller's destinations."""
        readiness, inputs = self.services.readiness_checker(
            prepare_handoff, worker_handoffs_dir,
        )
        if inputs is not None:
            spec = inputs.prepare_manifest.aggregate_output_spec
            destinations = [
                output_root / spec.review, output_root / spec.unactionable,
                *(output_root / item.path for item in spec.filtered),
                cache_output,
            ]
            resolved_destinations = {path.resolve() for path in destinations}
            handoffs = {prepare_handoff.resolve()}
            handoffs.update(
                (worker_handoffs_dir / worker_aggregate_handoff_name(worker_id)).resolve()
                for worker_id in inputs.prepare_manifest.worker_ids
            )
            if len(resolved_destinations) != len(destinations) or resolved_destinations & handoffs:
                raise ValueError("Aggregate input and output paths must be distinct")
        return self._aggregate(
            readiness,
            inputs,
            output_root=output_root,
            cache_output=cache_output,
        )

    def _aggregate(
        self,
        readiness: dict[str, Any],
        inputs: VerifiedAggregateInputs | None,
        *,
        output_root: Path,
        cache_output: Path,
    ) -> dict[str, Any]:
        if inputs is None:
            return {
                "state": "failed",
                "failed_workers": readiness["failed_workers"],
                "failure_reason": "one or more workers failed; aggregate was not run",
            }
        prepare_manifest = inputs.prepare_manifest
        spec = prepare_manifest.aggregate_output_spec
        final_output_paths = {
            "review": output_root / spec.review,
            "unactionable": output_root / spec.unactionable,
            "cache": cache_output,
        }
        filtered = [(output_root / item.path, item.format) for item in spec.filtered]
        worker_manifests = inputs.worker_manifests
        self._log_start(
            readiness=readiness,
            prepare_manifest=prepare_manifest,
        )
        try:
            self._write_outputs(inputs, final_output_paths, filtered)
        except DuplicateOutputInvariantError as exc:
            logger.error("Aggregate duplicate invariant: %s", exc)
            return {
                "state": "failed",
                "failure_reason": str(exc),
                "cache_merge_summary": self.merge_cache(
                    worker_manifests=worker_manifests,
                    target_path=final_output_paths["cache"],
                ),
                "duplicate_output": {
                    "output_kind": exc.output_kind,
                    "duplicate_key": exc.duplicate_key,
                    "context": exc.context,
                },
            }
        cache_merge_summary = self.merge_cache(
            worker_manifests=worker_manifests,
            target_path=final_output_paths["cache"],
        )
        self._log_output_summaries(
            final_output_paths=final_output_paths,
            filtered_output_paths=[path for path, _ in filtered],
        )
        logger.info(
            "Aggregate completed with %s worker results",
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
                "cache": cache_output.as_posix(),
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
        output_merger.validate_unique_result_rows(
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

    def merge_cache(
        self,
        *,
        worker_manifests: list[WorkerAggregateManifest],
        target_path: Path,
    ) -> dict[str, Any]:
        """Merge worker cache payloads and log the aggregate summary."""
        cache_merge_summary = merge_worker_caches(
            (manifest.cache for manifest in worker_manifests),
            target_path=target_path,
        )
        logger.info(
            "Aggregate cache merge: candidates=%d merged=%d "
            "missing=%d invalid=%d final=%s",
            cache_merge_summary["candidate_cache_count"],
            cache_merge_summary["merged_cache_count"],
            cache_merge_summary["missing_cache_count"],
            cache_merge_summary["invalid_cache_count"],
            cache_merge_summary["final_cache_path"],
        )
        return cache_merge_summary

    def _log_start(
        self,
        *,
        readiness: dict[str, Any],
        prepare_manifest: PrepareAggregateManifest,
    ) -> None:
        logger.debug(
            "Aggregate starting with readiness=%s derived_paths=%s",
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
        final_output_paths: dict[str, Path],
        filtered_output_paths: list[Path],
    ) -> None:
        logger.debug(
            "Aggregate output summaries: %s",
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
