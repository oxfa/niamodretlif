"""Verify prepared handoff contents, identity, and restore."""

from __future__ import annotations
import json
from pathlib import Path
import pytest
from tests.support.handoff_test_support import (
    BATCH,
    WORKER,
    empty_source_item_index,
    prepare_and_restore,
    write_prepared_batch,
)

from workflow_pipeline.pipeline_run.handoff_io import read_strict_json, write_json
from workflow_pipeline.paths import PathLayout
from workflow_pipeline.pipeline_run.handoffs import (
    HandoffRequest,
    restore_handoff,
    stage_worker_inputs,
    validate_worker_inputs,
)
from workflow_pipeline.prepare.prepare_to_aggregate_manifest import (
    load_prepare_aggregate_manifest_for_batch,
)
from workflow_pipeline.prepare.prepare_to_worker_manifest import (
    PreparedRuntimeMetadata,
    PrepareWorkerManifest,
    load_prepare_worker_manifest_for_worker,
)
from workflow_pipeline.prepare.source_items import SourceItemHandoff


def test_prepare_worker_stages_and_restores_populated_and_empty_assignments(
    tmp_path: Path,
) -> None:
    """Round-trip each worker's sole input manifest into its own state root."""
    assignments = {
        WORKER: {"example.com": "ads.example.com"},
        "worker-2": {"example.net": "bad.example.net"},
        "worker-3": {},
    }
    prepare_root = tmp_path / "prepare"
    staging = tmp_path / "worker-stage"
    config_name = "direct"
    prepared = write_prepared_batch(
        prepare_root, config_name=config_name, worker_ids=list(assignments)
    )
    manifests = {worker.worker_id: worker.manifest for worker in prepared.worker_manifests}
    worker_ids = json.dumps(list(assignments))
    stage_worker_inputs(
        state_root=prepare_root,
        batch_id=BATCH,
        worker_ids_json=worker_ids,
        destination=staging,
    )
    validate_worker_inputs(
        state_root=prepare_root,
        batch_id=BATCH,
        worker_ids_json=worker_ids,
        destination=staging,
    )

    workers_path = Path(".workflow_state") / "batches" / BATCH / "workers"
    manifest_name = "worker-input-manifest.json"
    produced = _archive_files(prepare_root / workers_path)
    assert set(produced) == {
        Path(worker_id) / manifest_name for worker_id in assignments
    }
    for worker_id, roots in assignments.items():
        member = Path(worker_id) / manifest_name
        members = {
            workers_path / member: produced[member],
        }
        manifest = _restore_worker_input(
            staging / worker_id,
            tmp_path / "restored" / worker_id,
            request=HandoffRequest(
                "prepare-worker", BATCH, worker_id=worker_id, config_name=config_name,
            ),
            members=members,
        )
        assert manifest == manifests[worker_id]
        _assert_worker_assignment(manifest.prepared_metadata, roots)


def _archive_files(root: Path) -> dict[Path, bytes]:
    return {
        path.relative_to(root): path.read_bytes()
        for path in root.rglob("*")
        if path.is_file()
    }


def _restore_worker_input(
    source: Path, restored: Path, *, request: HandoffRequest, members: dict[Path, bytes],
) -> PrepareWorkerManifest:
    assert _archive_files(source) == members
    restore_handoff(state_root=restored, source=source, request=request)
    assert _archive_files(restored) == members
    assert request.worker_id is not None
    return load_prepare_worker_manifest_for_worker(
        batch_id=request.batch_id, worker_id=request.worker_id, state_root=restored
    )


def _assert_worker_assignment(
    metadata: PreparedRuntimeMetadata, roots: dict[str, str],
) -> None:
    assert set(metadata.delegation_roots) == set(roots)
    assert len(metadata.profiles.delegation) == len(roots)
    assert len(metadata.profiles.host_resolution) == len(roots)
    assert len(metadata.profiles.ip_location) == len(roots)
    for root, input_domain in roots.items():
        root_work = metadata.delegation_roots[root]
        assert root_work.delegation_profile_id == 0
        assert set(root_work.input_domains) == {input_domain}
        input_work = root_work.input_domains[input_domain]
        assert input_work.host_resolution_profile_id == 0
        assert input_work.ip_location_profile_id == 0


@pytest.mark.parametrize(
    ("changes", "error"),
    [
        ({"unexpected": True}, "invalid prepare worker configuration"),
        ({"batch_id": "batch-999-attempt-1"}, "prepare worker configuration identity mismatch"),
        ({"worker_id": "worker-99"}, "prepare worker configuration identity mismatch"),
    ],
)
def test_prepare_worker_loader_rejects_invalid_manifest(
    tmp_path: Path, changes: dict[str, object], error: str
) -> None:
    """Reject unknown fields and mismatched identity in the sole manifest."""
    prepare_and_restore(tmp_path)
    worker_root = tmp_path / "worker"
    paths = PathLayout(worker_root).workflow_state
    path = paths.prepare_worker_config_path(batch_id=BATCH, worker_id=WORKER)
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload.update(changes)
    path.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(ValueError, match=error):
        load_prepare_worker_manifest_for_worker(
            batch_id=BATCH, worker_id=WORKER, state_root=worker_root
        )


def test_restore_rejects_prepare_worker_config_identity_mismatch(
    tmp_path: Path,
) -> None:
    """Worker restore checks its config identity against the workflow input."""
    prepare_and_restore(tmp_path)
    source = tmp_path / "worker-stage" / WORKER
    restored_root = tmp_path / "mismatched-worker"

    with pytest.raises(ValueError, match="identity mismatch"):
        restore_handoff(
            state_root=restored_root,
            source=source,
            request=HandoffRequest(
                "prepare-worker",
                BATCH,
                worker_id=WORKER,
                config_name="direct",
            ),
        )

    assert not restored_root.exists()


@pytest.mark.parametrize(
    ("field", "value", "error"),
    [
        ("unexpected", True, "invalid prepare aggregate manifest"),
        ("preparation_terminal_rows", {}, "preparation terminal rows must be a JSON array"),
        ("preparation_terminal_rows", [{"host": "example.org"}], "preparation_terminal_rows"),
    ],
)
def test_prepare_aggregate_loader_rejects_invalid_manifest(
    tmp_path: Path, field: str, value: object, error: str,
) -> None:
    """Reject unknown fields and invalid terminal-row data."""
    prepare_and_restore(tmp_path)
    aggregate_root = tmp_path / "aggregate"
    batch = PathLayout(aggregate_root).workflow_state.batch_root(batch_id=BATCH)
    path = batch / "aggregate-input-manifest.json"
    payload = read_strict_json(path)
    payload[field] = value
    write_json(path, payload)

    with pytest.raises(ValueError, match=error):
        load_prepare_aggregate_manifest_for_batch(
            batch_id=BATCH, state_root=aggregate_root
        )


def test_source_item_index_rejects_unknown_fields() -> None:
    """Reject unknown fields in the source-item index."""
    handoff = SourceItemHandoff(
        batch_id=BATCH,
        item_records=(),
        index_payload={**empty_source_item_index(BATCH), "unexpected": True},
        diagnostic_records=(),
    )

    with pytest.raises(ValueError, match="unexpected|fields|schema"):
        handoff.validate()
