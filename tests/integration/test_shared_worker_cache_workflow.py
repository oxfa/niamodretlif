"""Exercise repository-wide Worker cache selection, saving, and retention."""

import json
import os
import subprocess
from pathlib import Path

import pytest
import yaml


MAIN = "refs/heads/main"
PREVIEW = "refs/heads/preview"
PREVIOUS = "worker-cache-1796126400"
LATEST = "worker-cache-1796126401"


def _load_job(project_root: Path, workflow: str, job: str) -> dict:
    path = project_root / ".github/workflows" / workflow
    return yaml.safe_load(path.read_text())["jobs"][job]


def _batch_step(project_root: Path, job: str, step_id: str) -> dict:
    return next(
        step for step in _load_job(project_root, "_pipeline-run-batch.yml", job)["steps"]
        if step.get("id") == step_id
    )


def _run_step(tmp_path: Path, script: str, **env: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script],
        cwd=tmp_path,
        env={
            "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}",
            "GITHUB_REPOSITORY": "example/pipeline",
            "GITHUB_REF": MAIN,
            "GITHUB_OUTPUT": str(tmp_path / "outputs"),
            **env,
        },
        capture_output=True,
        text=True,
        check=False,
    )


def _install_cache_api(tmp_path: Path, pages: list[list[dict]]) -> None:
    (tmp_path / "cache-pages.json").write_text(
        json.dumps([{"actions_caches": page} for page in pages])
    )
    gh = tmp_path / "gh"
    gh.write_text(
        """#!/bin/bash
case "$1:$2" in
  api:repos/example/pipeline/actions/caches)
    printf '%s\n' "$*" >> list-calls
    if [[ ${CACHE_API_ERROR:-} ]]; then exit 69; fi
    cat cache-pages.json
    ;;
  api:repos/example/pipeline/actions/caches/*)
    [[ "$3 $4" == "--method DELETE" ]] || exit 91
    printf '%s\n' "${2##*/}" >> deleted-ids
    ;;
  *) exit 90 ;;
esac
"""
    )
    gh.chmod(0o700)


def _entry(cache_id: int, key: str, day: int, ref: str = MAIN) -> dict:
    return {
        "id": cache_id,
        "key": key,
        "ref": ref,
        "created_at": f"2026-12-{day:02d}T00:00:00Z",
    }


@pytest.mark.parametrize("scenario", ["newest", "empty", "api-failure"])
def test_prepare_selects_one_exact_shared_cache_key(
    project_root: Path, tmp_path: Path, scenario: str
) -> None:
    """Verify prepare selects one exact shared cache key."""
    step = _batch_step(project_root, "prepare_run", "select_worker_cache")
    pages = [[_entry(1, PREVIOUS, 1)], [
        _entry(2, LATEST, 2),
        _entry(3, "worker-cache-1796126402-extra", 3),
        _entry(4, "worker-cache-1796126403", 3, PREVIEW),
        _entry(5, "worker-cache-direct-1796126403", 3),
    ]] if scenario == "newest" else [[]]
    _install_cache_api(tmp_path, pages)
    result = _run_step(
        tmp_path, step["run"], CACHE_API_ERROR="1" if scenario == "api-failure" else ""
    )
    output = tmp_path / "outputs"
    if scenario == "api-failure":
        assert result.returncode == 69
        assert not output.exists()
    else:
        assert result.returncode == 0, result.stderr
        expected = LATEST if scenario == "newest" else ""
        assert output.read_text() == f"key={expected}\n"
    args = (tmp_path / "list-calls").read_text()
    assert "--paginate --slurp" in args
    assert f"ref={MAIN}" in args
    assert "key=worker-cache-" in args


@pytest.mark.parametrize("present", [True, False])
def test_aggregate_verifies_the_saved_key_before_publication(
    project_root: Path, tmp_path: Path, present: bool
) -> None:
    """Verify aggregate verifies the saved key before publication."""
    step = _batch_step(project_root, "aggregate_and_publish", "confirm_worker_cache")
    pages = [[_entry(1, LATEST, 2, PREVIEW), _entry(2, LATEST + "0", 2)]]
    if present:
        pages.append([_entry(3, LATEST, 2)])
    _install_cache_api(tmp_path, pages)
    result = _run_step(
        tmp_path, step["run"], CACHE_KEY=LATEST, AGGREGATE_LOG_PATH="aggregate.log",
    )
    assert result.returncode == (0 if present else 1), result.stderr
    log = (tmp_path / "aggregate.log").read_text()
    assert (
        f"saved Worker cache: {LATEST}" if present else f"Could not confirm Worker cache {LATEST}"
    ) in log
    assert f"ref={MAIN}" in (tmp_path / "list-calls").read_text()
    assert f"key={LATEST}" in (tmp_path / "list-calls").read_text()
    steps = _load_job(project_root, "_pipeline-run-batch.yml", "aggregate_and_publish")["steps"]
    names = [step.get("name") for step in steps]
    save_index = names.index("Save merged Worker cache")
    assert save_index < steps.index(step) < names.index("Push published state")
    assert step["if"] == steps[save_index]["if"]
    assert not step.get("continue-on-error")


@pytest.mark.parametrize(
    ("timestamps", "expected"),
    [
        (["1796126401"], LATEST),
        (["1796126400", "1796126401"], LATEST),
        (["1796126400", "1796126400"], None),
    ],
)
def test_aggregate_generates_a_fresh_unix_seconds_key(
    project_root: Path, tmp_path: Path, timestamps: list[str], expected: str | None
) -> None:
    """Verify aggregate generates a fresh unix seconds key."""
    step = _batch_step(project_root, "aggregate_and_publish", "inspect_merged_worker_cache")
    (tmp_path / "aggregate.json").write_text(
        json.dumps({"cache_merge_summary": {"merged_cache_count": 1}})
    )
    (tmp_path / "worker-cache-merged.sqlite3").write_bytes(b"merged fixture")
    (tmp_path / "seconds").write_text("\n".join(timestamps) + "\n")
    date = tmp_path / "date"
    date.write_text(
        "#!/bin/bash\n[[ $1 == +%s ]] || exit 90\nhead -n1 seconds\n"
        "tail -n+2 seconds > remaining-seconds\nmv remaining-seconds seconds\n"
    )
    date.chmod(0o700)
    sleep = tmp_path / "sleep"
    sleep.write_text("#!/bin/bash\n[[ $1 == 1 ]]\n")
    sleep.chmod(0o700)
    result = _run_step(
        tmp_path,
        step["run"],
        CACHE_RESTORE_KEY=PREVIOUS,
        MERGED_WORKER_CACHE_PATH="worker-cache-merged.sqlite3",
        AGGREGATE_LOG_PATH="aggregate.log",
    )
    assert (result.returncode == 0) is (expected is not None)
    output = tmp_path / "outputs"
    if expected:
        assert output.read_text().splitlines() == ["should_save=true", f"cache_key={expected}"]
    else:
        assert not output.exists() or "cache_key=" not in output.read_text()


def test_cleanup_keeps_latest_worker_snapshot_per_ref_and_two_codeql_caches(
    project_root: Path, tmp_path: Path
) -> None:
    """Verify cleanup keeps latest worker snapshot per ref and two codeql caches."""
    cleanup = _load_job(project_root, "pipeline-cleanup.yml", "cleanup")
    step = next(
        step for step in cleanup["steps"] if step["name"] == "Delete stale Worker and CodeQL caches"
    )
    _install_cache_api(tmp_path, [
        [_entry(1, PREVIOUS, 1), _entry(3, PREVIOUS, 1, PREVIEW)],
        [
            _entry(2, LATEST, 2),
            _entry(4, LATEST, 3, PREVIEW),
            _entry(5, "codeql-overlay-base-database-a", 1),
            _entry(6, "codeql-overlay-base-database-b", 2),
            _entry(7, "codeql-overlay-base-database-c", 3),
            _entry(8, "worker-cache-1796126402-other", 3),
            _entry(9, "worker-cache-block-1796126402", 3),
            _entry(10, "uv-cache", 3),
        ],
    ])
    result = _run_step(tmp_path, step["run"], **cleanup["env"])
    assert result.returncode == 0, result.stderr
    assert sorted((tmp_path / "deleted-ids").read_text().splitlines()) == ["1", "3", "5"]


@pytest.mark.parametrize("exit_code", [0, 69])
def test_scheduled_dispatch_requests_block_on_the_direct_ref(
    project_root: Path, tmp_path: Path, exit_code: int,
) -> None:
    """Verify scheduled dispatch requests block on the direct ref."""
    job = _load_job(project_root, "pipeline-direct.yml", "dispatch_block")
    assert len(job["steps"]) == 1
    step = job["steps"][0]
    assert step["env"]["GH_TOKEN"] == "${{ github.token }}"
    gh = tmp_path / "gh"
    gh.write_text(
        "#!/bin/bash\n"
        '[[ $GH_TOKEN == test-token ]] || exit 90\n'
        "printf '%s\\n' \"$@\" >> dispatch-args\n"
        'exit "$DISPATCH_EXIT_CODE"\n'
    )
    gh.chmod(0o700)
    result = _run_step(
        tmp_path, step["run"], GITHUB_REF_NAME="release/lists",
        GH_TOKEN="test-token", DISPATCH_EXIT_CODE=str(exit_code),
    )
    assert result.returncode == exit_code, result.stderr
    assert (tmp_path / "dispatch-args").read_text().splitlines() == [
        "workflow", "run", "pipeline-block.yml",
        "--repo", "example/pipeline", "--ref", "release/lists",
    ]


def test_run_history_cleanup_retains_two_completed_runs_per_profile_and_preserves_active_runs(
    project_root: Path, tmp_path: Path
) -> None:
    """Verify run history cleanup retains two completed runs per profile and preserves active runs.
    """
    cleanup = _load_job(project_root, "pipeline-cleanup.yml", "cleanup")
    step = next(
        step for step in cleanup["steps"] if step["name"] == "Delete stale pipeline workflow runs"
    )
    records = [
        {"id": index, "status": status, "created_at": f"2026-12-{index:02d}T00:00:00Z"}
        for index, status in enumerate(
            ["completed", "completed", "completed", "pending", "in_progress"], start=1
        )
    ]
    (tmp_path / "direct-runs.json").write_text(json.dumps({"workflow_runs": records}))
    (tmp_path / "block-runs.json").write_text(
        json.dumps({"workflow_runs": [dict(record, id=record["id"] + 10) for record in records]})
    )
    curl = tmp_path / "curl"
    curl.write_text(
        """#!/bin/bash
case "${!#}" in
  */workflows/pipeline-direct.yml/runs[?]*) cat direct-runs.json ;;
  */workflows/pipeline-block.yml/runs[?]*) cat block-runs.json ;;
  */workflows/pipeline-cleanup.yml/runs[?]*)
    printf '%s\n' "${!#}" >> cleanup-list-calls
    printf '{"workflow_runs":[]}\n'
    ;;
  */actions/runs/*) printf '%s\n' "${!#}" >> deleted-runs ;;
  *) exit 90 ;;
esac
"""
    )
    curl.chmod(0o700)
    result = _run_step(
        tmp_path,
        step["run"].replace("${{ github.api_url }}", "https://example.invalid"),
        GITHUB_TOKEN="test-token",
        TMPDIR=str(tmp_path),
        **cleanup["env"],
    )
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "deleted-runs").read_text().splitlines() == [
        "https://example.invalid/repos/example/pipeline/actions/runs/1",
        "https://example.invalid/repos/example/pipeline/actions/runs/11",
    ]
    assert (tmp_path / "cleanup-list-calls").read_text().splitlines() == [
        "https://example.invalid/repos/example/pipeline/actions/workflows/"
        "pipeline-cleanup.yml/runs?per_page=100&page=1",
    ]


@pytest.mark.parametrize("profile", ["direct", "block"])
def test_batch_identity_disambiguates_diagnostics_and_handoffs(
    project_root: Path, tmp_path: Path, profile: str
) -> None:
    """Verify batch identity disambiguates diagnostics and handoffs."""
    step = _batch_step(project_root, "prepare_run", "identity")
    result = _run_step(
        tmp_path, step["run"],
        CONFIG_PATH=f"config/{profile}.yaml", GITHUB_RUN_ID="123", GITHUB_RUN_ATTEMPT="2",
    )
    assert result.returncode == 0, result.stderr
    batch_id = f"batch-{profile}-123-attempt-2"
    assert (tmp_path / "outputs").read_text() == f"batch_id={batch_id}\n"
    prepare = _load_job(project_root, "_pipeline-run-batch.yml", "prepare_run")
    stage = next(
        step
        for step in prepare["steps"]
        if step.get("name") == "Stage Prepare diagnostics for upload"
    )
    log = tmp_path / "prepare.log"
    log.write_text("Prepare diagnostic\n")
    result = _run_step(
        tmp_path, stage["run"],
        BATCH_ID=batch_id, DIAGNOSTIC_PATHS=stage["env"]["DIAGNOSTIC_PATHS"],
    )
    assert result.returncode == 0, result.stderr
    assert {path.name for path in tmp_path.glob("*.log")} == {
        "prepare.log",
        f"{batch_id}-prepare.log",
    }
    assert (tmp_path / f"{batch_id}-prepare.log").read_bytes() == b"Prepare diagnostic\n"
    for job, id_expression in (
        ("prepare_run", "steps.identity.outputs.batch_id"),
        ("run_workers", "needs.prepare_run.outputs.batch_id"),
        ("aggregate_and_publish", "needs.prepare_run.outputs.batch_id"),
    ):
        steps = _load_job(project_root, "_pipeline-run-batch.yml", job)["steps"]
        uploads = [step for step in steps if step.get("uses") == "actions/upload-artifact@v7"]
        assert uploads
        for upload in uploads:
            field = "name" if upload["with"]["archive"] else "path"
            assert id_expression in upload["with"][field]
