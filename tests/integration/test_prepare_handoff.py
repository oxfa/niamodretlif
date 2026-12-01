"""Verify downloaded Prepare handoff contents and identity."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.support.handoff_test_support import (
    WORKER,
    prepare_and_download,
    prepare_aggregate_handoff_path,
    prepare_worker_handoff_path,
    simulate_handoff_download,
    write_prepared_batch,
)
from workflow_pipeline.prepare.prepare_to_aggregate_manifest import load_prepare_aggregate_manifest
from workflow_pipeline.prepare.prepare_to_worker_manifest import (
    PreparedRuntimeMetadata,
    load_prepare_worker_manifest,
)


def test_prepare_worker_downloads_populated_and_empty_assignments(
    tmp_path: Path,
) -> None:
    """Round-trip each worker's sole input manifest into its own state root."""
    assignments = {
        WORKER: {"example.com": "ads.example.com"},
        "worker-2": {"example.net": "bad.example.net"},
        "worker-3": {},
    }
    prepare_root = tmp_path / "prepare"
    config_name = "direct"
    prepared = write_prepared_batch(
        prepare_root, config_name=config_name, worker_ids=list(assignments)
    )
    manifests = {worker.worker_id: worker.manifest for worker in prepared.worker_manifests}
    batch_path = Path("handoffs")
    produced = _handoff_files(prepare_root / batch_path)
    assignment_names = {
        Path(f"prepare-to-{worker_id}.json") for worker_id in assignments
    }
    assert set(produced) == assignment_names | {Path(f"prepare-to-aggregate.json")}
    for worker_id, roots in assignments.items():
        upload = prepare_worker_handoff_path(
            state_root=prepare_root, worker_id=worker_id,
        )
        target = prepare_worker_handoff_path(
            state_root=tmp_path / worker_id, worker_id=worker_id,
        )
        assert simulate_handoff_download(upload, target.parent) == target
        assert _handoff_files(target.parent) == {Path(target.name): produced[Path(upload.name)]}
        manifest = load_prepare_worker_manifest(target)
        assert manifest == manifests[worker_id]
        _assert_worker_assignment(manifest.prepared_metadata, roots)


def _handoff_files(root: Path) -> dict[Path, bytes]:
    return {
        path.relative_to(root): path.read_bytes()
        for path in root.rglob("*")
        if path.is_file()
    }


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
        ({"batch_id": "batch-999-attempt-1"}, "invalid prepare worker configuration"),
        ({"worker_id": "unknown"}, "invalid worker ID"),
        ({"worker_id": 1}, "worker_id must be a string"),
    ],
)
def test_prepare_worker_loader_rejects_invalid_manifest(
    tmp_path: Path, changes: dict[str, object], error: str
) -> None:
    """Reject unknown fields and invalid Worker IDs in the sole manifest."""
    prepare_and_download(tmp_path)
    worker_root = tmp_path / "worker"
    path = prepare_worker_handoff_path(state_root=worker_root, worker_id=WORKER)
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload.update(changes)
    path.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(ValueError, match=error):
        load_prepare_worker_manifest(path)


@pytest.mark.parametrize(
    ("field", "value", "error"),
    [
        ("unexpected", True, "invalid prepare aggregate handoff"),
        ("preparation_terminal_rows", {}, "preparation_terminal_rows"),
        ("preparation_terminal_rows", [{"host": "example.org"}], "preparation_terminal_rows"),
    ],
)
def test_prepare_aggregate_loader_rejects_invalid_manifest(
    tmp_path: Path, field: str, value: object, error: str,
) -> None:
    """Reject unknown fields and invalid terminal-row data."""
    prepare_and_download(tmp_path)
    aggregate_root = tmp_path / "aggregate"
    path = prepare_aggregate_handoff_path(state_root=aggregate_root)
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload[field] = value
    path.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(ValueError, match=error):
        load_prepare_aggregate_manifest(path)


def test_prepare_manifest_rejects_transferred_source_index(tmp_path):
    prepare_and_download(tmp_path)
    root = tmp_path / "aggregate"
    path = prepare_aggregate_handoff_path(state_root=root)
    document = json.loads(path.read_text(encoding="utf-8"))
    document["source_item_index"] = {}
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(ValueError, match="source_item_index"):
        load_prepare_aggregate_manifest(path)
