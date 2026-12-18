"""Check independent diagnostics and failed Prepare staging behavior."""

import json
from pathlib import Path

import pytest
import yaml

from tests.support.handoff_test_support import (
    check_fixture_handoffs,
    prepare_aggregate_handoff_path,
    prepare_worker_handoff_path,
    simulate_handoff_download,
    worker_aggregate_handoff_path,
    write_prepared_run,
)
from tests.support.public_suffix_test_support import fixture_public_suffix_snapshot
from tests.support.runtime_stage_support import lookup_actionable_delegation
from workflow_pipeline.pipeline_run.commands import main
from workflow_pipeline.worker.runtime import lookup_services
from workflow_pipeline.worker.worker_to_aggregate_manifest import (
    WorkerAggregateManifest,
    write_worker_aggregate_manifest,
)

WORKER = "worker-01"


@pytest.fixture(name="local_prepare_config")
def write_local_prepare_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Write a local source and configuration for Prepare diagnostics."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "fixture.txt").write_text("ads.example.com\n", encoding="utf-8")
    config = tmp_path / "fixture.yaml"
    config.write_text(
        json.dumps({
            "sources": [{
                "id": "fixture",
                "input": {"type": "file", "location": "fixture.txt", "format": "plain"},
            }],
            "worker": {"defaults": {"host_resolution": {"enabled": False}}},
            "aggregate": {"output": {
                "filtered": [{"path": "output/filtered.txt"}],
                "review": "output/review.csv",
                "unactionable": "output/unactionable.txt",
            }},
        }),
        encoding="utf-8",
    )
    return config


def _prepare_args(root: Path, config: Path) -> list[str]:
    handoff = prepare_aggregate_handoff_path(state_root=root)
    return [
        "prepare",
        "--config",
        str(config),
        "--prepare-to-aggregate-handoff",
        str(handoff),
        "--prepare-to-worker-handoffs-dir",
        str(handoff.parent),
    ]


def _worker_args(root: Path, worker_id: str) -> list[str]:
    prepared = prepare_worker_handoff_path(state_root=root, worker_id=worker_id)
    inbox = root / "worker-inboxes" / worker_id
    assignment = inbox / prepared.name
    if prepared.is_file():
        simulate_handoff_download(prepared, inbox)
    result = worker_aggregate_handoff_path(state_root=root, worker_id=worker_id)
    return [
        "worker",
        "--prepare-to-worker-handoff",
        str(assignment),
        "--worker-to-aggregate-handoff",
        str(result),
        "--worker-cache",
        str(root / "scratch" / f"{worker_id}.sqlite3"),
    ]


def _check_downloaded_handoffs(source: Path, aggregate: Path) -> dict:
    handoff = prepare_aggregate_handoff_path(state_root=source)
    destination = prepare_aggregate_handoff_path(state_root=aggregate).parent
    simulate_handoff_download(handoff, destination)
    for result in handoff.parent.glob("worker-*-to-aggregate.json"):
        simulate_handoff_download(result, destination)
    return check_fixture_handoffs(aggregate)[0]


def test_prepare_invalidates_each_prepare_manifest_once(
    tmp_path, local_prepare_config, monkeypatch
):
    """Verify prepare invalidates each prepare manifest once."""
    write_prepared_run(tmp_path, config_name="block", worker_ids=[WORKER])
    completion = prepare_aggregate_handoff_path(state_root=tmp_path)
    assignment = prepare_worker_handoff_path(
        worker_id=WORKER, state_root=tmp_path
    )
    observed = []
    unlink = Path.unlink

    def trace_unlink(path, *args, **kwargs):
        if path in {completion, assignment}:
            observed.append(path)
        return unlink(path, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", trace_unlink)
    assert main([
        *_prepare_args(tmp_path, local_prepare_config), "--worker-count", "1",
    ]) == 0
    assert observed == [completion, assignment]
    assert completion.is_file()
    assert assignment.is_file()


@pytest.mark.parametrize("next_workers", [[WORKER, "worker-02"], [WORKER]])
def test_reprepare_requires_worker_results_for_the_new_assignments(
    tmp_path, local_prepare_config, monkeypatch, next_workers
):
    """Verify reprepare requires worker results for the new assignments."""
    monkeypatch.setattr(
        lookup_services, "lookup_delegation_async", lookup_actionable_delegation
    )
    prepare = _prepare_args(tmp_path, local_prepare_config)
    assert main([*prepare, "--worker-count", "2"]) == 0
    assignment = prepare_worker_handoff_path(
        worker_id=WORKER, state_root=tmp_path
    )
    initial = json.loads(assignment.read_text(encoding="utf-8"))
    assert initial["prepared_metadata"]["profiles"]["host_resolution"] == []
    for worker_id in (WORKER, "worker-02"):
        assert main(_worker_args(tmp_path, worker_id)) == 0
    assert (
        _check_downloaded_handoffs(tmp_path, tmp_path / "first-aggregate")["state"]
        == "ready_success"
    )

    other_worker_result = write_worker_aggregate_manifest(
        WorkerAggregateManifest(
            worker_id=WORKER,
            public_suffix_snapshot_sha256=fixture_public_suffix_snapshot()["sha256"],
            conclusion="failure",
            failure_reason="fixture",
        ),
        worker_aggregate_handoff_path(state_root=tmp_path / "other-attempt", worker_id=WORKER),
    )
    previous = other_worker_result.read_bytes()
    config = json.loads(local_prepare_config.read_text(encoding="utf-8"))
    config["worker"]["defaults"]["host_resolution"]["enabled"] = True
    local_prepare_config.write_text(json.dumps(config), encoding="utf-8")

    assert main([*prepare, "--worker-count", str(len(next_workers))]) == 0
    updated = json.loads(assignment.read_text(encoding="utf-8"))
    assert updated["prepared_metadata"]["profiles"]["host_resolution"]
    with pytest.raises(ValueError, match="handoff file set mismatch") as error:
        _check_downloaded_handoffs(tmp_path, tmp_path / "next-aggregate")
    missing = [worker_aggregate_handoff_path(
        worker_id=worker_id, state_root=tmp_path,
    ).name for worker_id in next_workers]
    assert str(error.value) == f"handoff file set mismatch: missing={missing!r} unexpected=[]"
    assert other_worker_result.read_bytes() == previous


def test_reprepare_clears_dropped_worker_assignments(tmp_path, local_prepare_config):
    """Verify reprepare clears dropped worker assignments."""
    prepare = _prepare_args(tmp_path, local_prepare_config)
    other_attempt = tmp_path / "other-attempt"
    assert main([*_prepare_args(other_attempt, local_prepare_config), "--worker-count", "2"]) == 0
    assert main([*prepare, "--worker-count", "2"]) == 0

    dropped = "worker-02"
    dropped_assignment = prepare_worker_handoff_path(
        worker_id=dropped, state_root=tmp_path
    )
    other_assignment = prepare_worker_handoff_path(
        worker_id=dropped, state_root=other_attempt
    )
    assert dropped_assignment.is_file()
    other_assignment_bytes = other_assignment.read_bytes()

    assert main([*prepare, "--worker-count", "1"]) == 0
    assert not dropped_assignment.exists()
    assert other_assignment.read_bytes() == other_assignment_bytes
    assert main(_worker_args(tmp_path, dropped)) == 1
    assert not worker_aggregate_handoff_path(
        worker_id=dropped, state_root=tmp_path
    ).exists()
    with pytest.raises(ValueError, match="handoff file set mismatch") as error:
        _check_downloaded_handoffs(tmp_path, tmp_path / "aggregate")
    missing = worker_aggregate_handoff_path(
        worker_id=WORKER, state_root=tmp_path,
    ).name
    assert str(error.value) == f"handoff file set mismatch: missing={[missing]!r} unexpected=[]"


def test_prepare_diagnostics_have_their_own_best_effort_upload(project_root):
    """Verify prepare diagnostics have their own best effort upload."""
    jobs = yaml.safe_load((project_root / ".github/workflows/_run-pipeline.yml").read_text())[
        "jobs"
    ]
    steps = jobs["prepare_run"]["steps"]
    data = next(
        step for step in steps if step.get("name") == "Upload Prepare handoff for Aggregate"
    )
    assert data["with"]["if-no-files-found"] == "error"
    assert "if" not in data
    diagnostics = [
        step for step in steps
        if step.get("uses") == "actions/upload-artifact@v7" and step.get("continue-on-error")
    ]
    stage = next(
        step for step in steps if step.get("name") == "Stage Prepare diagnostics for upload"
    )
    files = ["settings.json", "validate-settings.log", "prepare.json", "prepare.log"]
    assert stage["env"]["DIAGNOSTIC_PATHS"].splitlines() == files
    assert stage["if"] == "${{ !cancelled() }}"
    assert stage["continue-on-error"] is True
    assert steps.index(stage) < steps.index(diagnostics[0])
    assert [step["with"]["path"] for step in diagnostics] == [
        "attempt-${{ github.run_attempt }}-" + name for name in files
    ]
    for step in diagnostics:
        assert step["if"] == "${{ !cancelled() }}"
        assert step["with"]["if-no-files-found"] == "ignore"


@pytest.mark.parametrize("invalid_payload", [
    {"unexpected": "field"},
    {"config_name": "../block"},
    {"config_name": None},
    {"output": {}},
])
def test_prepare_rejects_invalid_aggregate_json_before_emitting_path(
    tmp_path, local_prepare_config, capsys, monkeypatch, invalid_payload,
):
    """Verify prepare rejects invalid aggregate JSON before emitting path."""
    dump = json.dump

    def corrupt_aggregate(payload, handle, **kwargs):
        if "output" in payload:
            payload = {**payload, **invalid_payload}
        dump(payload, handle, **kwargs)

    monkeypatch.setattr(json, "dump", corrupt_aggregate)
    with pytest.raises(ValueError):
        main([
            *_prepare_args(tmp_path, local_prepare_config), "--worker-count", "1",
        ])
    assert capsys.readouterr().out == ""
    expected = prepare_aggregate_handoff_path(state_root=tmp_path)
    assert not expected.exists()
    assert {p.name for p in expected.parent.iterdir()} == {"prepare-to-worker-01.json"}


def test_prepare_retry_invalidates_previous_documents_if_planning_fails(tmp_path):
    """Verify prepare retry invalidates previous documents if planning fails."""
    old_workers = [WORKER, "worker-02"]
    write_prepared_run(tmp_path, config_name="block", worker_ids=old_workers)
    result = write_worker_aggregate_manifest(
        WorkerAggregateManifest(
            public_suffix_snapshot_sha256=fixture_public_suffix_snapshot()["sha256"],
            worker_id=WORKER, conclusion="failure", failure_reason="fixture",
        ),
        worker_aggregate_handoff_path(state_root=tmp_path, worker_id=WORKER),
    )
    with pytest.raises(ValueError, match="unable to read config file"):
        main([
            *_prepare_args(tmp_path, tmp_path / "missing.yaml"),
            "--worker-count", "1",
        ])
    assert not prepare_aggregate_handoff_path(state_root=tmp_path).exists()
    for worker_id in old_workers:
        assert not prepare_worker_handoff_path(
            worker_id=worker_id, state_root=tmp_path,
        ).exists()
    assert not result.exists()
