"""Aggregate readiness barrier owner."""

from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import Any

from workflow_pipeline.prepare.prepare_to_aggregate_manifest import (
    PrepareAggregateManifest,
    SourceItemHandoff,
    load_prepare_aggregate_manifest,
)
from workflow_pipeline.worker.worker_to_aggregate_manifest import (
    WorkerAggregateManifest,
    load_worker_aggregate_manifest,
    worker_aggregate_handoff_name,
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
        self,
        *,
        prepare_path: Path,
        worker_handoffs_dir: Path,
    ) -> tuple[dict[str, Any], VerifiedAggregateInputs | None]:
        """Validate the supplied Prepare file and Worker results directory."""
        if prepare_path.is_symlink():
            raise ValueError(f"symlink in Prepare handoff: {prepare_path}")
        if not prepare_path.is_file():
            raise ValueError(f"unable to read JSON handoff: {prepare_path} is not a regular file")
        prepare = load_prepare_aggregate_manifest(prepare_path)
        worker_ids = prepare.worker_ids
        expected_paths = {
            worker_handoffs_dir / worker_aggregate_handoff_name(worker_id): worker_id
            for worker_id in worker_ids
        }
        expected = set(expected_paths)
        if prepare_path.parent.resolve() == worker_handoffs_dir.resolve():
            expected.add(worker_handoffs_dir / prepare_path.name)
        actual = set(worker_handoffs_dir.iterdir())
        if actual != expected:
            missing = sorted(path.name for path in expected - actual)
            unexpected = sorted(path.name for path in actual - expected)
            raise ValueError(f"handoff file set mismatch: {missing=} {unexpected=}")
        manifests = []
        for path, worker_id in expected_paths.items():
            if path.is_symlink():
                raise ValueError(f"symlink in Worker result: {path}")
            if not path.is_file():
                raise ValueError(f"Worker result is not a regular file: {path}")
            result = load_worker_aggregate_manifest(path, worker_id=worker_id)
            if result.public_suffix_snapshot_sha256 != prepare.public_suffix_snapshot.sha256:
                raise ValueError(f"PSL snapshot digest mismatch for Worker {worker_id}")
            manifests.append(result)
        failed = [
            {"worker_id": manifest.worker_id, "failure_reason": manifest.failure_reason}
            for manifest in manifests
            if manifest.conclusion == "failure"
        ]
        result = {"worker_ids": worker_ids}
        if failed:
            return {**result, "state": "ready_failed", "failed_workers": failed}, None
        return {**result, "state": "ready_success"}, VerifiedAggregateInputs(
            prepare,
            prepare.replay_sources(),
            manifests,
        )
