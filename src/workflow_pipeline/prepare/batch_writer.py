"""Prepare-step batch planning and artifact writing owner."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from workflow_pipeline.prepare.assignment import (
    PreparedBatchPlanningInputs,
    PreparedWorkerManifest,
    WorkerAssignmentPlanner,
    WorkerManifestBuildRequest,
)
from workflow_pipeline.prepare.models import PreparedInputSet
from workflow_pipeline.prepare.pipeline_config import PipelineConfigLoader
from workflow_pipeline.prepare.planner import PreparationPlanner
from workflow_pipeline.prepare.prepare_to_aggregate_manifest import (
    ManuallyAddedDomain,
    PrepareAggregateManifest,
    aggregate_output_spec_from_config,
    write_prepare_aggregate_handoff,
)
from workflow_pipeline.prepare.source_items import SourceItemHandoff
from workflow_pipeline.worker.assignment_manifest import (
    prepare_worker_handoff_name,
    write_prepare_worker_handoff,
)


@dataclass
class PreparedBatch:
    """All committed batch artifacts written by the prepare step."""

    config_name: str
    prepare_aggregate_manifest: PrepareAggregateManifest
    worker_manifests: list[PreparedWorkerManifest]


@dataclass(frozen=True)
class _WorkerAssignmentArtifacts:
    worker_manifests: list[PreparedWorkerManifest]


class PreparedBatchWriter:
    """Plan and publish prepare-owned worker and aggregate handoffs."""

    def __init__(
        self,
        *,
        assignment_planner: WorkerAssignmentPlanner | None = None,
        preparation_planner: PreparationPlanner | None = None,
    ) -> None:
        self.assignment_planner = assignment_planner or WorkerAssignmentPlanner()
        self.preparation_planner = preparation_planner

    def prepare_batch(
        self,
        *,
        config_path: Path,
        handoff_output: Path,
        assignments_dir: Path,
        worker_ids: list[str],
    ) -> tuple[dict[str, str], str]:
        """Prepare a batch and return its Worker and Aggregate handoff paths."""
        stale_paths = _prior_handoffs(assignments_dir)
        assignment_paths = {
            assignments_dir / prepare_worker_handoff_name(worker_id)
            for worker_id in worker_ids
        }
        output_paths = {path.resolve() for path in stale_paths + list(assignment_paths)}
        if handoff_output.resolve() in output_paths:
            raise ValueError("Prepare handoff output overlaps a batch handoff")
        if config_path.resolve() in {handoff_output.resolve(), *output_paths}:
            raise ValueError("Prepare outputs overlap the configuration file")
        _invalidate_batch(handoff_output, stale_paths)
        config = PipelineConfigLoader().load(config_path)
        preparation_planner = self.preparation_planner or PreparationPlanner(
            source_root=Path.cwd()
        )
        prepared_inputs = preparation_planner.prepare_config(config)
        prepared = self.from_prepared_inputs(
            prepared_inputs=prepared_inputs,
            worker_ids=worker_ids,
        )
        _require_matching_public_suffix_snapshots(prepared)
        return self._publish(
            prepared, handoff_output=handoff_output, assignments_dir=assignments_dir
        )

    def from_prepared_inputs(
        self,
        *,
        prepared_inputs: PreparedInputSet,
        worker_ids: list[str],
    ) -> PreparedBatch:
        """Build a batch from already-prepared input metadata."""
        config_name = str(prepared_inputs.config["config_name"])
        source_item_handoff = SourceItemHandoff.build(
            prepared_inputs=prepared_inputs,
        )
        valid_source_hosts = source_item_handoff.valid_source_hosts
        manually_added_domains = [
            ManuallyAddedDomain(host=host, registrable_domain=entry.registrable_domain)
            for host, entry in sorted(prepared_inputs.manual_inputs.added_entries.items())
            if host not in valid_source_hosts
        ]
        planning_inputs = self.assignment_planner.planning_inputs_from_prepared(
            prepared_inputs
        )
        assignment_artifacts = self._build_worker_assignment_artifacts(
            planning_inputs=planning_inputs,
            prepared_inputs=prepared_inputs,
            worker_ids=worker_ids,
            input_record_count=(
                source_item_handoff.retained_line_count + len(manually_added_domains)
            ),
        )

        return PreparedBatch(
            config_name=config_name,
            prepare_aggregate_manifest=PrepareAggregateManifest(
                config_name=config_name,
                public_suffix_snapshot=prepared_inputs.public_suffix_snapshot,
                aggregate_output_spec=aggregate_output_spec_from_config(
                    output_config=prepared_inputs.config["output"],
                ),
                worker_ids=[
                    manifest.worker_id
                    for manifest in assignment_artifacts.worker_manifests
                ],
                excluded_source_hosts=sorted(prepared_inputs.manual_inputs.excluded_hosts),
                manually_added_domains=manually_added_domains,
                preparation_terminal_rows=prepared_inputs.preparation_terminal_rows,
                source_metadata=source_item_handoff.source_metadata,
                source_records=list(source_item_handoff.item_records),
                source_diagnostics=list(source_item_handoff.diagnostic_records),
            ),
            worker_manifests=assignment_artifacts.worker_manifests,
        )

    def _build_worker_assignment_artifacts(
        self,
        *,
        planning_inputs: PreparedBatchPlanningInputs,
        prepared_inputs: PreparedInputSet,
        worker_ids: list[str],
        input_record_count: int,
    ) -> _WorkerAssignmentArtifacts:
        total_work_units = sum(
            plan.entry_count for plan in planning_inputs.root_plans.values()
        )
        if (
            total_work_units < 1
            and not prepared_inputs.preparation_terminal_rows
            and input_record_count < 1
        ):
            raise ValueError("config produced no input lines to process")
        if not worker_ids:
            if total_work_units > 0:
                raise ValueError(
                    "at least one worker_id is required to prepare a batch"
                )
            return _WorkerAssignmentArtifacts(worker_manifests=[])
        worker_root_plans, _ = self.assignment_planner.assign(
            planning_inputs=planning_inputs,
            worker_ids=worker_ids,
        )
        return _WorkerAssignmentArtifacts(
            worker_manifests=self.assignment_planner.build_worker_manifests(
                WorkerManifestBuildRequest(
                    config_name=str(prepared_inputs.config["config_name"]),
                    public_suffix_snapshot=prepared_inputs.public_suffix_snapshot,
                    runtime=prepared_inputs.config["worker_runtime"],
                    worker_ids=worker_ids,
                    worker_root_plans=worker_root_plans,
                )
            ),
        )

    def write(
        self, prepared: PreparedBatch, *, handoff_output: Path, assignments_dir: Path,
    ) -> list[str]:
        """Write an already planned batch to the supplied destinations."""
        _require_matching_public_suffix_snapshots(prepared)
        _invalidate_batch(handoff_output, _prior_handoffs(assignments_dir))
        worker_paths, aggregate_path = self._publish(
            prepared, handoff_output=handoff_output, assignments_dir=assignments_dir,
        )
        return sorted([*worker_paths.values(), aggregate_path])

    def _publish(
        self, prepared: PreparedBatch, *, handoff_output: Path, assignments_dir: Path,
    ) -> tuple[dict[str, str], str]:
        worker_paths = {}
        for worker in prepared.worker_manifests:
            filename = prepare_worker_handoff_name(worker.worker_id)
            path = write_prepare_worker_handoff(
                worker.manifest,
                assignments_dir / filename,
            )
            worker_paths[worker.worker_id] = path.as_posix()
        path = write_prepare_aggregate_handoff(prepared.prepare_aggregate_manifest, handoff_output)
        return worker_paths, path.as_posix()


def _require_matching_public_suffix_snapshots(prepared: PreparedBatch) -> None:
    expected_digest = prepared.prepare_aggregate_manifest.public_suffix_snapshot.sha256
    if any(
        worker.manifest.public_suffix_snapshot.sha256 != expected_digest
        for worker in prepared.worker_manifests
    ):
        raise ValueError("PSL snapshot mismatch in prepared batch")


def _prior_handoffs(assignments_dir: Path) -> list[Path]:
    return [
        *assignments_dir.glob("prepare-to-worker-*.json"),
        *assignments_dir.glob("worker-*-to-aggregate.json"),
    ]


def _invalidate_batch(completion: Path, stale_paths: list[Path]) -> None:
    """Clear completion and previous handoffs for this batch."""
    for path in [completion, *stale_paths]:
        path.unlink(missing_ok=True)
