"""Contract tests for canonical downloaded handoff paths."""

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from tests.support.handoff_test_support import (
    check_fixture_handoffs,
    prepare_aggregate_handoff_path,
    prepare_worker_handoff_path,
    worker_aggregate_handoff_path,
    simulate_handoff_download,
    write_prepare_aggregate_fixture,
    write_prepare_worker_fixture,
)
from workflow_pipeline.pipeline_run.settings import default_worker_ids
from workflow_pipeline.prepare.prepare_to_aggregate_manifest import (
    load_prepare_aggregate_manifest,
    write_prepare_aggregate_handoff,
)
from workflow_pipeline.worker.assignment_manifest import load_prepare_worker_assignment

def _prepare_file(root: Path) -> Path:
    write_prepare_aggregate_fixture(root)
    return prepare_aggregate_handoff_path(state_root=root)


def _worker_file(root: Path, worker: str) -> Path:
    write_prepare_worker_fixture(root, worker_id=worker)
    return prepare_worker_handoff_path(
        state_root=root, worker_id=worker
    )


def _files(root: Path) -> dict[str, bytes]:
    return {
        p.relative_to(root).as_posix(): p.read_bytes()
        for p in root.rglob("*")
        if p.is_file()
    }


@pytest.mark.parametrize("worker", ["prepare", "Prepare"])
def test_worker_result_cannot_claim_prepare_manifest_name(worker: str) -> None:
    """Verify worker result cannot claim prepare manifest name."""
    with pytest.raises(ValueError):
        worker_aggregate_handoff_path(
            state_root=Path("."), worker_id=worker
        )


@pytest.mark.parametrize("value", ["", ".", "..", "../worker", "a/b"])
def test_handoff_identity_rejects_paths(value: str) -> None:
    """Verify handoff identity rejects paths."""
    with pytest.raises(ValueError):
        prepare_worker_handoff_path(state_root=Path("."), worker_id=value)
    with pytest.raises(ValueError):
        worker_aggregate_handoff_path(state_root=Path("."), worker_id=value)


def test_worker_roster_requires_a_positive_count() -> None:
    """Verify worker roster requires a positive count."""
    workers = default_worker_ids(21)
    assert len(workers) == 21
    assert workers[:2] == ["worker-01", "worker-02"]
    assert workers[-1] == "worker-21"
    for value in (0, -1):
        with pytest.raises(ValueError, match="at least 1"):
            default_worker_ids(value)


@pytest.mark.parametrize("with_manifest", [False, True], ids=["missing", "extra-file"])
def test_aggregate_requires_only_the_expected_prepare_and_worker_files(
    tmp_path: Path, with_manifest: bool,
) -> None:
    """Check the required Prepare download and the exact handoff file set."""
    manifest = _prepare_file(tmp_path)
    if with_manifest:
        manifest.with_name("unexpected.txt").write_text("unexpected")
    else:
        manifest.unlink()
    error = "unexpected=.*unexpected.txt" if with_manifest else "unable to read JSON handoff"
    with pytest.raises(ValueError, match=error):
        check_fixture_handoffs(
            tmp_path,
        )


@pytest.mark.parametrize("case", ["directory", "symlink"])
def test_aggregate_requires_a_regular_prepare_download(tmp_path: Path, case: str) -> None:
    """Verify aggregate requires a regular prepare download."""
    manifest = _prepare_file(tmp_path)
    original = tmp_path / "original.json"
    manifest.replace(original)
    if case == "directory":
        manifest.mkdir()
    else:
        manifest.symlink_to(original)
    error = "not a regular file" if case == "directory" else "symlink"
    with pytest.raises(ValueError, match=error):
        check_fixture_handoffs(
            tmp_path,
        )


@pytest.mark.parametrize("phase", ["prepare", "consume"])
@pytest.mark.parametrize("invalid_json", ["yaml", "duplicate-key", "nonfinite-number"])
def test_prepare_aggregate_rejects_invalid_manifest_at_both_boundaries(
    tmp_path: Path,
    monkeypatch,
    phase: str,
    invalid_json: str,
) -> None:
    """Reject invalid JSON before publication and after transport."""
    destination = tmp_path / "destination"
    original = _prepare_file(tmp_path / "state")
    valid = json.dumps(json.loads(original.read_bytes()))
    malformed = {
        "yaml": yaml.safe_dump(json.loads(valid)),
        "duplicate-key": valid.replace('"output": {', '"output": {}, "output": {'),
        "nonfinite-number": valid.replace(
            '"preparation_terminal_rows": []', '"preparation_terminal_rows": [1e999]'
        ),
    }
    assert malformed[invalid_json] != valid
    if phase == "prepare":
        manifest = load_prepare_aggregate_manifest(original)
        monkeypatch.setattr(json, "dump", lambda _payload, handle, **_kwargs: handle.write(
            malformed[invalid_json]
        ))
        with pytest.raises(ValueError, match="unable to read JSON handoff"):
            write_prepare_aggregate_handoff(manifest, prepare_aggregate_handoff_path(destination))
        assert not _files(destination)
    else:
        target = prepare_aggregate_handoff_path(state_root=destination)
        simulate_handoff_download(original, target.parent)
        target.write_text(malformed[invalid_json], encoding="utf-8")
        with pytest.raises(ValueError, match="unable to read JSON handoff"):
            check_fixture_handoffs(
                destination,
            )


@pytest.mark.parametrize(
    "runtime_identity",
    [
        {"worker_id": "worker-02-extra", "config_name": "block"},
        {"worker_id": "", "config_name": "block"},
        {"worker_id": "worker-01", "config_name": "../another"},
        {"config_name": "block"},
    ],
)
def test_worker_reader_rejects_invalid_runtime_identity(
    tmp_path: Path, runtime_identity: dict[str, str]
) -> None:
    """Verify worker reader rejects invalid runtime identity."""
    runtime_path = _worker_file(tmp_path, "worker-01")
    document = json.loads(runtime_path.read_bytes())
    for field in ("worker_id", "config_name"):
        document.pop(field)
    document.update(runtime_identity)
    runtime_path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(
        ValueError,
        match="invalid worker ID|config_name is required|invalid prepare worker configuration",
    ):
        load_prepare_worker_assignment(runtime_path)


@pytest.mark.parametrize(
    ("corruption", "diagnostic"),
    [
        pytest.param("yaml", "Expecting value", id="yaml"),
        pytest.param(
            "duplicate-identity-key", "duplicate JSON object key 'worker_id'",
            id="duplicate-identity-key",
        ),
        pytest.param(
            "nested-duplicate-key", "duplicate JSON object key 'delegation'",
            id="nested-duplicate-key",
        ),
        *[
            pytest.param(value, f"invalid JSON constant {value}", id=value)
            for value in ("NaN", "Infinity", "-Infinity")
        ],
        *[
            pytest.param(value, f"nonfinite JSON number {value}", id=value)
            for value in ("1e999", "-1e999")
        ],
    ],
)
def test_worker_reader_rejects_invalid_runtime_json(
    tmp_path: Path, corruption: str, diagnostic: str
) -> None:
    """Reject malformed JSON at the decoder when reading a Worker assignment."""
    runtime_path = _worker_file(tmp_path, "worker-01")
    valid = runtime_path.read_text(encoding="utf-8")
    payload = json.loads(valid)
    if corruption == "yaml":
        invalid = yaml.safe_dump(payload)
    elif corruption == "duplicate-identity-key":
        identity = f'"worker_id": {json.dumps(payload["worker_id"])}'
        assert valid.count(identity) == 1
        invalid = valid.replace(identity, f"{identity}, {identity}")
    else:
        minimums = payload["runtime_spec"]["runtime"]["stage_concurrency"]["minimums"]
        delegation = f'"delegation": {minimums["delegation"]}'
        assert valid.count(delegation) == 1
        replacement = (
            f"{delegation}, {delegation}"
            if corruption == "nested-duplicate-key"
            else f'"delegation": {corruption}'
        )
        invalid = valid.replace(delegation, replacement)
    runtime_path.write_text(invalid, encoding="utf-8")
    with pytest.raises(
        ValueError, match=rf"unable to read JSON handoff .*: {re.escape(diagnostic)}"
    ):
        load_prepare_worker_assignment(runtime_path)


@pytest.mark.parametrize("worker_id", ["worker-01", "invalid"])
def test_worker_cli_reports_invalid_minimum_for_an_identified_worker(
    tmp_path: Path, project_root: Path, worker_id: str,
) -> None:
    """Verify worker CLI reports invalid minimum for an identified worker."""
    assignment = _worker_file(tmp_path, "worker-01")
    document = json.loads(assignment.read_bytes())
    document["worker_id"] = worker_id
    document["runtime_spec"]["runtime"]["stage_concurrency"]["minimums"]["delegation"] = 0
    assignment.write_text(json.dumps(document), encoding="utf-8")
    handoff = tmp_path / "worker-01-to-aggregate.json"
    cache = tmp_path / "worker-cache.sqlite"
    result = subprocess.run(
        [
            sys.executable, str(project_root / "src" / "pipeline_run.py"), "worker",
            "--prepare-to-worker-handoff", str(assignment),
            "--worker-to-aggregate-handoff", str(handoff),
            "--worker-cache", str(cache),
        ],
        cwd=tmp_path, capture_output=True, text=True, check=False,
    )

    assert result.returncode == 1, result.stderr
    report = json.loads(result.stdout)
    assert report["overall_conclusion"] == "failure"
    assert not cache.exists()
    if worker_id == "invalid":
        assert report["worker_id"] is None
        assert report["handoff_path"] is None
        assert not handoff.exists()
    else:
        assert report["worker_id"] == worker_id
        assert report["handoff_path"] == str(handoff)
        assert report["handoff_recording_error"] is None
        terminal = json.loads(handoff.read_bytes())
        assert terminal["conclusion"] == "failure"
        assert terminal["worker_id"] == worker_id
        assert (
            terminal["public_suffix_snapshot_sha256"]
            == document["public_suffix_snapshot"]["sha256"]
        )
        assert terminal["failure_reason"] == report["error_reason"]
        assert "minimums.delegation" in terminal["failure_reason"]
