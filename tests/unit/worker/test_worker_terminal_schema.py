"""Closed Worker terminal result schema."""

import json

import pytest

from tests.support.public_suffix_test_support import fixture_public_suffix_snapshot
from workflow_pipeline.worker.worker_to_aggregate_manifest import (
    load_worker_aggregate_manifest,
)


def _failure(**changes):
    return json.dumps({
        "worker_id": "worker-1", "conclusion": "failure",
        "public_suffix_snapshot_sha256": fixture_public_suffix_snapshot()["sha256"],
        "failure_reason": "fixture error", **changes,
    })


def test_terminal_failure_schema(tmp_path):
    """Verify terminal failure schema."""
    handoff = tmp_path / "result.json"
    handoff.write_text(_failure(), encoding="utf-8")
    result = load_worker_aggregate_manifest(handoff, worker_id="worker-1")
    assert result.conclusion == "failure"
    assert result.failure_reason == "fixture error"


def test_terminal_failure_requires_the_public_suffix_digest(tmp_path):
    """Verify terminal failure requires the public suffix digest."""
    handoff = tmp_path / "result.json"
    payload = json.loads(_failure())
    payload.pop("public_suffix_snapshot_sha256", None)
    handoff.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(ValueError, match="public_suffix_snapshot_sha256"):
        load_worker_aggregate_manifest(handoff, worker_id="worker-1")


@pytest.mark.parametrize(
    ("changes", "diagnostic"),
    [
        ({"worker_id": "worker-2"}, "worker result identity mismatch"),
        ({"unexpected": "field"}, "Extra inputs are not permitted"),
        ({"failure_reason": " "}, "requires only its identity, PSL digest and failure reason"),
        ({"cache": None}, "requires only its identity, PSL digest and failure reason"),
    ],
)
def test_terminal_failure_rejects_invalid_documents(tmp_path, changes, diagnostic):
    """Verify terminal failure rejects invalid documents."""
    handoff = tmp_path / "result.json"
    handoff.write_text(_failure(**changes), encoding="utf-8")
    with pytest.raises(ValueError, match=diagnostic):
        load_worker_aggregate_manifest(handoff, worker_id="worker-1")
