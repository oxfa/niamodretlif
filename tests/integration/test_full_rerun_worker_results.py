"""Exercise same-attempt workflow checks and downloaded Worker JSON files."""

import json
import os
import shlex
import subprocess
import sys
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, TypedDict

import pytest
import yaml

from tests.support.handoff_test_support import (
    aggregate_fixture,
    check_fixture_handoffs,
    prepare_aggregate_handoff_path,
    write_prepare_aggregate_fixture,
)
from tests.support.public_suffix_test_support import fixture_public_suffix_snapshot
from tests.support.workflow_step_support import run_bash_step

WORKERS = ("worker-01", "worker-02", "worker-03")


@pytest.mark.parametrize("job_id", ["run_workers", "aggregate_and_publish"])
@pytest.mark.parametrize(
    ("prepared_profile", "prepared_attempt", "accepted"),
    [("direct", "1", False), ("direct", "2", True), ("block", "2", False),
     ("direct", "", False)],
)
def test_job_requires_prepare_from_current_attempt(
    project_root, job_id, prepared_profile, prepared_attempt, accepted
):
    """Verify job requires prepare from current attempt."""
    workflow = project_root / ".github/workflows/_run-pipeline.yml"
    job = yaml.safe_load(workflow.read_text())["jobs"][job_id]
    step = job["steps"][0]
    assert step["env"] == {
        "PREPARE_ATTEMPT": "${{ needs.prepare_run.outputs.prepare_attempt }}",
        "PREPARED_PROFILE": "${{ needs.prepare_run.outputs.prepared_profile }}",
    }
    result = subprocess.run(
        ["bash", "-e", "-c", step["run"]],
        env={
            "GITHUB_RUN_ATTEMPT": "2",
            "CONFIG_NAME": "direct",
            "PREPARE_ATTEMPT": prepared_attempt,
            "PREPARED_PROFILE": prepared_profile,
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == (0 if accepted else 1)
    if not accepted:
        assert "Re-run all jobs" in result.stdout


class _WorkerHandoffDocument(TypedDict, total=False):
    worker_id: str
    conclusion: str
    public_suffix_snapshot_sha256: str
    registrable_domain_results: list[dict[str, object]]
    input_domain_results: list[dict[str, object]]
    cache: dict[str, str] | None
    failure_reason: str
    unexpected: str


def _worker_download(
    downloads: Path, worker: str, *, problem: str | None = None
) -> tuple[str, bytes]:
    filename = f"{worker}-to-aggregate.json"
    document: _WorkerHandoffDocument = {
        "worker_id": "worker-99" if problem == "identity" else worker,
        "conclusion": "success",
        "public_suffix_snapshot_sha256": fixture_public_suffix_snapshot()["sha256"],
        "registrable_domain_results": [],
        "input_domain_results": [],
        "cache": None,
    }
    if problem == "failure":
        document = {
            "worker_id": worker,
            "public_suffix_snapshot_sha256": fixture_public_suffix_snapshot()["sha256"],
            "conclusion": "failure", "failure_reason": "fixture failure",
        }
    if problem == "unexpected-field":
        document["unexpected"] = "field"
    if problem == "invalid-cache":
        document["cache"] = {"sqlite_base64": "invalid!", "sha256": "0" * 64}
    if problem == "schema":
        document.pop("cache")
    payload = b"broken json" if problem == "json" else json.dumps(document).encode()
    path = downloads / filename
    if problem == "name":
        path = downloads / f"{worker}-unexpected.json"
    if problem == "zip":
        path.with_suffix(".zip").write_bytes(b"PK")
    elif problem == "directory":
        path.mkdir()
    elif problem == "symlink":
        path.symlink_to(downloads / f"{WORKERS[0]}-to-aggregate.json")
    elif problem != "missing":
        path.write_bytes(payload)
    if problem == "extra":
        (downloads / "extra.json").write_text("{}")
    return filename, payload


def _prepare_downloads(state_root: Path, workers: tuple[str, ...]) -> Path:
    write_prepare_aggregate_fixture(state_root)
    handoff = prepare_aggregate_handoff_path(state_root=state_root)
    payload = json.loads(handoff.read_text())
    payload["worker_ids"] = list(workers)
    handoff.write_text(json.dumps(payload))
    return handoff.parent


@pytest.mark.parametrize("count", [1, 3])
def test_aggregate_reads_complete_run_from_download_directory(tmp_path, count):
    """Verify aggregate reads a complete run from the download directory."""
    workers = WORKERS[:count]
    downloads = _prepare_downloads(tmp_path, workers)
    expected = dict(_worker_download(downloads, worker) for worker in workers)
    ready, inputs = check_fixture_handoffs(tmp_path)
    assert ready["state"] == "ready_success"
    assert inputs is not None
    assert [manifest.worker_id for manifest in inputs.worker_manifests] == list(workers)
    assert {name: (downloads / name).read_bytes() for name in expected} == expected


@pytest.mark.parametrize(
    ("problem", "error"),
    [
        ("missing", "missing"), ("name", "unexpected"),
        ("identity", "mismatch"), ("unexpected-field", "Extra inputs"), ("json", "JSON"),
        ("zip", "unexpected"), ("directory", "not a regular file"),
        ("extra", "unexpected"), ("symlink", "symlink"),
        ("schema", "requires typed outcomes"), ("unlisted-worker", "unexpected"),
    ],
)
def test_invalid_worker_download_prevents_aggregation(tmp_path, problem, error):
    """Verify invalid worker download prevents aggregation."""
    state_root, output_root = tmp_path / "state", tmp_path / "output"
    workers = WORKERS[:2]
    downloads = _prepare_downloads(
        state_root, workers[:1] if problem == "unlisted-worker" else workers,
    )
    name, payload = _worker_download(downloads, workers[0])
    _worker_download(downloads, workers[1], problem=problem)
    with pytest.raises(ValueError, match=error):
        aggregate_fixture(
            state_root=state_root, output_root=output_root,
        )
    assert not output_root.exists()
    assert (downloads / name).read_bytes() == payload


def test_worker_failure_download_prevents_aggregation(tmp_path):
    """Verify worker failure download prevents aggregation."""
    state_root, output_root = tmp_path / "state", tmp_path / "output"
    worker = WORKERS[0]
    downloads = _prepare_downloads(state_root, (worker,))
    _worker_download(downloads, worker, problem="failure")
    outcome = aggregate_fixture(
        state_root=state_root, output_root=output_root,
    )
    assert outcome["state"] == "failed"
    assert outcome["failed_workers"] == [{"worker_id": worker, "failure_reason": "fixture failure"}]
    assert not output_root.exists()


@pytest.mark.parametrize("case", ["fresh", "existing", "file", "symlink", "dangling-symlink"])
def test_fresh_handoff_directory_protects_download_destination(project_root, tmp_path, case):
    """Verify fresh handoff directory protects download destination."""
    workflow = project_root / ".github/workflows/_run-pipeline.yml"
    config = yaml.safe_load(workflow.read_text())
    jobs = config["jobs"]
    assert config["env"]["HANDOFFS_DIR"] == "handoffs"
    steps = [
        next(
            step
            for step in jobs[job]["steps"]
            if step.get("name") == "Create fresh handoff directory"
        )
        for job in ("prepare_run", "run_workers", "aggregate_and_publish")
    ]
    assert steps[0] == steps[1] == steps[2]
    target = tmp_path / "handoffs"
    destination = tmp_path if case == "symlink" else tmp_path / "missing"
    if case == "existing":
        target.mkdir()
        (target / "existing.json").write_text("unmodified")
    elif case == "file":
        target.write_text("unmodified")
    elif case in {"symlink", "dangling-symlink"}:
        target.symlink_to(destination, target_is_directory=True)
    result = subprocess.run(
        ["bash", "-c", steps[0]["run"]],
        cwd=tmp_path,
        env={**os.environ, "HANDOFFS_DIR": "handoffs"},
        capture_output=True, text=True, check=False,
    )
    if case == "fresh":
        assert result.returncode == 0, result.stderr
        assert target.is_dir()
        assert not list(target.iterdir())
    else:
        assert result.returncode != 0
        if case == "existing":
            assert (target / "existing.json").read_text() == "unmodified"
        elif case == "file":
            assert target.read_text() == "unmodified"
        else:
            assert target.readlink() == destination


def test_invalid_embedded_cache_is_skipped_during_aggregation(tmp_path):
    """Verify invalid embedded cache is skipped during aggregation."""
    state_root, output_root = tmp_path / "state", tmp_path / "output"
    worker_id = WORKERS[0]
    downloads = _prepare_downloads(state_root, (worker_id,))
    _worker_download(downloads, worker_id, problem="invalid-cache")
    outcome = aggregate_fixture(
        state_root=state_root, output_root=output_root,
    )
    assert outcome["state"] == "aggregated"
    assert outcome["cache_merge_summary"]["invalid_cache_count"] == 1
    assert outcome["cache_merge_summary"]["merged_cache_count"] == 0


def _check_aggregate_handoff_steps(config: dict[str, Any]) -> tuple[str, str, str]:
    steps = config["jobs"]["aggregate_and_publish"]["steps"]
    configuration = next(
        step for step in steps if step.get("name") == "Create fresh handoff directory"
    )
    download = next(step for step in steps if step.get("name") == "Download Worker results")
    assert download["uses"] == "actions/download-artifact@v8"
    assert download["with"] == {
        "pattern": "worker-*-to-aggregate-attempt-${{ github.run_attempt }}.json",
        "path": "${{ env.HANDOFFS_DIR }}",
        "merge-multiple": True,
        "skip-decompress": True,
        "digest-mismatch": "error",
    }
    assert steps.index(configuration) < steps.index(download)
    aggregate = next(step for step in steps if step.get("id") == "aggregate_state")
    assert aggregate["env"] == {
        "PUBLISH_WORKTREE": "${{ steps.prepare_publish_worktree.outputs.path }}",
    }
    prepared = next(step for step in steps if step.get("name") == "Download Prepare handoff")
    restore = next(step for step in steps if step.get("id") == "restore_aggregate_handoffs")
    assert steps.index(prepared) < steps.index(download) < steps.index(restore)
    assert steps.index(restore) < steps.index(aggregate)
    return download["with"]["pattern"], restore["run"], aggregate["run"]


def _stage_attempt_downloads(
    tmp_path: Path, workers: tuple[str, ...], pattern: str,
) -> tuple[Path, dict[str, bytes]]:
    downloads = _prepare_downloads(tmp_path, workers).rename(tmp_path / "handoffs")
    expected = dict(_worker_download(downloads, worker_id) for worker_id in workers)
    expected["prepare-to-aggregate.json"] = (downloads / "prepare-to-aggregate.json").read_bytes()
    selector = pattern.replace("${{ github.run_attempt }}", "2")
    for filename in expected:
        wire_name = f"{Path(filename).stem}-attempt-2.json"
        (downloads / filename).rename(downloads / wire_name)
        if filename.startswith("worker-"):
            assert fnmatchcase(wire_name, selector)
    assert not fnmatchcase("worker-01-to-aggregate-attempt-1.json", selector)
    assert not fnmatchcase("worker-01-to-aggregate-attempt-12.json", selector)
    return downloads, expected


@pytest.mark.parametrize("count", [1, 3])
def test_aggregate_workflow_consumes_current_attempt_in_place(project_root, tmp_path, count):
    """Restore the current attempt's downloaded JSON before invoking Aggregate."""
    config = yaml.safe_load((project_root / ".github/workflows/_run-pipeline.yml").read_text())
    pattern, restore_script, aggregate_script = _check_aggregate_handoff_steps(config)
    downloads, expected = _stage_attempt_downloads(tmp_path, WORKERS[:count], pattern)
    restored = run_bash_step(
        restore_script, flags=("-eo", "pipefail"), cwd=tmp_path,
        env={**os.environ, "HANDOFFS_DIR": "handoffs", "GITHUB_RUN_ATTEMPT": "2"},
    )
    assert restored.returncode == 0, restored.stderr
    assert {file.name: file.read_bytes() for file in downloads.iterdir()} == expected
    python_cli = shlex.join([sys.executable, str(project_root / "src/pipeline_run.py")])
    script = aggregate_script.replace("./src/pipeline_run.py", python_cli)
    script = script.replace("${{ inputs.aggregate_log_level }}", "warning")
    output_root = tmp_path / "published"
    env = {
        **os.environ,
        "HANDOFFS_DIR": config["env"]["HANDOFFS_DIR"],
        "PUBLISH_WORKTREE": str(output_root), "AGGREGATE_LOG_PATH": "aggregate.log",
        "MERGED_WORKER_CACHE_PATH": config["env"]["MERGED_WORKER_CACHE_PATH"],
        "GITHUB_OUTPUT": str(tmp_path / "github-output"),
    }
    result = run_bash_step(script, flags=("-eo", "pipefail"), cwd=tmp_path, env=env)
    assert result.returncode == 0, result.stdout + result.stderr
    assert (tmp_path / "github-output").read_text() == "state=aggregated\n"
    assert (output_root / "output/filtered/block.txt").is_file()
    assert (tmp_path / "worker-cache-merged.sqlite3").is_file()
    assert not (tmp_path / "worker-cache.sqlite3").exists()
    assert not list(tmp_path.glob("worker-cache-merged.sqlite3-*"))
    assert not downloads.exists()
