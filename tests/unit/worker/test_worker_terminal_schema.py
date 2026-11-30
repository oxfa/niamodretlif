"""Closed Worker terminal result schema."""

import json

import pytest

from workflow_pipeline.worker.worker_to_aggregate_manifest import (
    parse_worker_aggregate_manifest,
)


def _failure(**changes):
    return json.dumps({
        "batch_id": "batch", "worker_id": "worker-1", "conclusion": "failure",
        "failure_reason": "fixture error", **changes,
    }).encode()


def test_terminal_failure_schema():
    result = parse_worker_aggregate_manifest(_failure(), batch_id="batch", worker_id="worker-1")
    assert result.conclusion == "failure"
    assert result.failure_reason == "fixture error"


@pytest.mark.parametrize("changes", [
    {"worker_id": "worker-2"}, {"batch_id": "other"}, {"extra": "field"},
    {"failure_reason": " "}, {"cache": None},
])
def test_terminal_failure_rejects_invalid_documents(changes):
    with pytest.raises(ValueError):
        parse_worker_aggregate_manifest(_failure(**changes), batch_id="batch", worker_id="worker-1")
