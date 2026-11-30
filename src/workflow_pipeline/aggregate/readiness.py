"""Aggregate readiness barrier owner."""

from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import Any

from workflow_pipeline.prepare.prepare_to_aggregate_manifest import (
    PrepareAggregateManifest,
    SourceItemHandoff,
    load_prepare_aggregate_manifest_for_batch,
)
from workflow_pipeline.worker.worker_to_aggregate_manifest import (
    WorkerAggregateManifest,
    load_worker_aggregate_manifest,
    worker_aggregate_handoff_path,
    worker_aggregate_manifest_paths,
)


@dataclasses.dataclass(frozen=True)
class VerifiedAggregateInputs:
    """Prepared inputs and finalized worker manifests checked for one batch."""

    prepare_manifest: PrepareAggregateManifest
    source_items: SourceItemHandoff
    worker_manifests: list[WorkerAggregateManifest]


class AggregateReadinessChecker:
    """Validate whether one batch is ready for aggregate processing."""

    def check(
        self, batch_id: str, *, state_root: Path
    ) -> tuple[dict[str, Any], VerifiedAggregateInputs | None]:
        """Load the terminal results and replay source records when ready."""
        prepare = load_prepare_aggregate_manifest_for_batch(
            batch_id=batch_id, state_root=state_root
        )
        worker_ids = prepare.worker_ids
        manifests: dict[str, WorkerAggregateManifest] = {}
        for path in worker_aggregate_manifest_paths(
            batch_id=batch_id, state_root=state_root
        ):
            worker_id = path.parent.name
            if worker_id not in worker_ids or path != worker_aggregate_handoff_path(
                batch_id=batch_id,
                worker_id=worker_id,
                state_root=state_root,
            ):
                raise ValueError(f"unexpected worker result: {path}")
            manifests[worker_id] = load_worker_aggregate_manifest(
                path,
                batch_id=batch_id,
                worker_id=worker_id,
            )
        missing = [worker_id for worker_id in worker_ids if worker_id not in manifests]
        if missing:
            return {
                "state": "not_ready",
                "batch_id": batch_id,
                "missing_worker_ids": missing,
            }, None
        ordered = [manifests[worker_id] for worker_id in worker_ids]
        failed = [
            {"worker_id": manifest.worker_id, "failure_reason": manifest.failure_reason}
            for manifest in ordered
            if manifest.conclusion == "failure"
        ]
        result = {"batch_id": batch_id, "worker_ids": worker_ids}
        if failed:
            return {**result, "state": "ready_failed", "failed_workers": failed}, None
        return {**result, "state": "ready_success"}, VerifiedAggregateInputs(
            prepare,
            prepare.replay_sources(),
            ordered,
        )


def validate_aggregate_readiness(batch_id: str, *, state_root: Path) -> dict[str, Any]:
    """Validate whether a batch is ready for aggregate execution."""
    status, _ = AggregateReadinessChecker().check(batch_id, state_root=state_root)
    return status
