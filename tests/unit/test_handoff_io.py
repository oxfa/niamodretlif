"""Exercise the strict JSON encoding used by data handoffs."""

from importlib.util import find_spec
from pathlib import Path

import pytest

from tests.support.handoff_test_support import (
    prepare_aggregate_handoff_path,
    prepare_worker_handoff_path,
    worker_aggregate_handoff_path,
    write_prepared_batch,
)
from workflow_pipeline.prepare.prepare_to_aggregate_manifest import load_prepare_aggregate_manifest
from workflow_pipeline.prepare.prepare_to_worker_manifest import load_prepare_worker_manifest
from workflow_pipeline.worker.worker_to_aggregate_manifest import (
    WorkerAggregateManifest,
    load_worker_aggregate_manifest,
    write_worker_aggregate_manifest,
)


@pytest.mark.parametrize(
    "module",
    [
        "workflow_pipeline.pipeline_run.handoff_io",
        "workflow_pipeline.prepare.handoff_json",
        "workflow_pipeline.pipeline_run.atomic_file",
    ],
)
def test_handoffs_have_no_central_io_module(module: str) -> None:
    assert find_spec(module) is None


def test_prepare_manifests_roundtrip_through_their_own_readers(tmp_path: Path):
    worker_id = "worker-01"
    batch = write_prepared_batch(tmp_path, config_name="block", worker_ids=[worker_id])
    aggregate = prepare_aggregate_handoff_path(state_root=tmp_path)
    assignment = prepare_worker_handoff_path(
        worker_id=worker_id, state_root=tmp_path
    )
    assert load_prepare_aggregate_manifest(aggregate) == batch.prepare_aggregate_manifest
    assert load_prepare_worker_manifest(assignment) == batch.worker_manifests[0].manifest
    assert aggregate.read_bytes().endswith(b"\n")
    assert assignment.read_bytes().endswith(b"\n")


def test_worker_handoff_roundtrip_preserves_utf8_and_trailing_newline(tmp_path: Path):
    manifest = WorkerAggregateManifest(
        worker_id="worker-01",
        conclusion="failure",
        failure_reason="域\nfixture",
    )
    path = write_worker_aggregate_manifest(manifest, worker_aggregate_handoff_path(state_root=tmp_path, worker_id=manifest.worker_id))
    document = path.read_bytes()
    assert "域".encode() in document
    assert document.endswith(b"\n")
    assert load_worker_aggregate_manifest(
        path, worker_id=manifest.worker_id
    ) == manifest


@pytest.mark.parametrize(
    ("text", "error"),
    [
        ('{"a": 1, "a": 2}', "duplicate JSON object key"),
        ('{"a": 1e999}', "nonfinite JSON number"),
        ('{"a": NaN}', "invalid JSON constant"),
        ("date: now", "Expecting value"),
    ],
)
def test_producer_json_readers_reject_invalid_documents(tmp_path: Path, text: str, error: str):
    path = tmp_path / "records.json"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ValueError, match=error):
        load_prepare_aggregate_manifest(path)
    with pytest.raises(ValueError, match=error):
        load_prepare_worker_manifest(path)
    with pytest.raises(ValueError, match=error):
        load_worker_aggregate_manifest(path, worker_id="worker-01")
