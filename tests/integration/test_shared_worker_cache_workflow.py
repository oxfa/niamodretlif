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


def _pipeline_step(project_root: Path, job: str, step_id: str) -> dict:
    return next(
        step for step in _load_job(project_root, "_run-pipeline.yml", job)["steps"]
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


def _entry(
    cache_id: int, key: str, day: int, ref: str = MAIN, *, accessed_day: int | None = None,
) -> dict:
    return {
        "id": cache_id,
        "key": key,
        "ref": ref,
        "created_at": f"2026-12-{day:02d}T00:00:00Z",
        "last_accessed_at": f"2026-12-{accessed_day or day:02d}T00:00:00Z",
    }


@pytest.mark.parametrize("scenario", ["newest", "empty", "api-failure"])
def test_prepare_selects_one_exact_shared_cache_key(
    project_root: Path, tmp_path: Path, scenario: str
) -> None:
    """Verify prepare selects one exact shared cache key."""
    step = _pipeline_step(project_root, "prepare_run", "select_worker_cache")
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


def test_shared_cache_writes_follow_the_calling_event(project_root: Path) -> None:
    """Automatic Block runs can publish after aggregation with cache writes skipped."""
    path = project_root / ".github/workflows/_run-pipeline.yml"
    workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
    steps = {
        step["name"]: step
        for step in workflow["jobs"]["aggregate_and_publish"]["steps"] if "name" in step
    }
    assert workflow["env"].get("SAVE_SHARED_CACHE") == (
        "${{ (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch') "
        "&& 'true' || 'false' }}"
    )
    cache_write_condition = (
        "${{ env.SAVE_SHARED_CACHE == 'true' && steps.aggregate_state.outputs.state == 'aggregated'"
    )
    assert steps["Inspect merged Worker cache"]["if"] == cache_write_condition + " }}"
    save_and_confirm_condition = (
        cache_write_condition
        + " && steps.inspect_merged_worker_cache.outputs.should_save == 'true' }}"
    )
    assert steps["Save merged Worker cache"]["if"] == save_and_confirm_condition
    assert steps["Confirm the merged Worker cache was saved"]["if"] == save_and_confirm_condition

    for name in (
        "Validate publish candidate sizes", "Commit aggregate outputs", "Push published state",
    ):
        assert steps[name]["if"] == (
            "${{ steps.aggregate_state.outputs.state == 'aggregated' }}"
        )


@pytest.mark.parametrize("present", [True, False])
def test_aggregate_verifies_the_saved_key_before_publication(
    project_root: Path, tmp_path: Path, present: bool
) -> None:
    """Verify aggregate verifies the saved key before publication."""
    step = _pipeline_step(project_root, "aggregate_and_publish", "confirm_worker_cache")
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
    steps = _load_job(project_root, "_run-pipeline.yml", "aggregate_and_publish")["steps"]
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
    step = _pipeline_step(project_root, "aggregate_and_publish", "inspect_merged_worker_cache")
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


def test_cleanup_prunes_stale_github_actions_caches(
    project_root: Path, tmp_path: Path
) -> None:
    """Exercise the cache retention rules across pages and Git refs."""
    cleanup = _load_job(project_root, "pipeline-run-cleanup.yml", "cleanup")
    step = cleanup["steps"][0]
    _install_cache_api(tmp_path, [
        [
            _entry(1, PREVIOUS, 1),
            _entry(3, PREVIOUS, 1, PREVIEW),
            _entry(11, "public-suffix-list-cache-1796126400", 1),
            _entry(16, "setup-uv-older-but-reused", 1, accessed_day=5),
        ],
        [
            _entry(2, LATEST, 2),
            _entry(4, LATEST, 3, PREVIEW),
            _entry(5, "codeql-overlay-base-database-a", 1),
            _entry(6, "codeql-overlay-base-database-b", 2),
            _entry(7, "codeql-overlay-base-database-c", 3),
            _entry(8, "worker-cache-1796126402-other", 3),
            _entry(9, "worker-cache-block-1796126402", 3),
            _entry(10, "uv-cache", 3),
            _entry(12, "public-suffix-list-cache-1796126401", 2),
            _entry(13, "public-suffix-list-cache-1796126400", 2, PREVIEW),
            _entry(14, "public-suffix-list-cache-1796126401", 2, PREVIEW),
            _entry(15, "public-suffix-list-cache-1796126402-extra", 3),
            _entry(17, "setup-uv-stale", 2, accessed_day=3),
            _entry(18, "setup-uv-recent", 3, accessed_day=4),
            _entry(19, "setup-uv-preview-previous", 1, PREVIEW),
            _entry(20, "setup-uv-preview-current", 2, PREVIEW),
            _entry(21, "worker-cache-direct-1796126403", 3, "refs/heads/archive"),
        ],
    ])
    result = _run_step(tmp_path, step["run"], **cleanup["env"])
    assert result.returncode == 0, result.stderr
    assert sorted(map(int, (tmp_path / "deleted-ids").read_text().splitlines())) == [
        1, 3, 5, 8, 9, 11, 13, 17, 21,
    ]


def _write_pipeline_run_history(tmp_path: Path) -> None:
    records = [
        {
            "id": index,
            "status": status,
            "conclusion": "success" if status == "completed" else None,
            "created_at": f"2026-12-{index:02d}T00:00:00Z",
        }
        for index, status in enumerate(
            ["completed", "completed", "completed", "pending", "in_progress"], start=1
        )
    ]
    (tmp_path / "direct-runs.json").write_text(json.dumps({"workflow_runs": records}))
    skipped = [
        {
            "id": index + 10,
            "status": status,
            "conclusion": "skipped" if status == "completed" else None,
            "created_at": f"2026-12-{index:02d}T00:00:00Z",
            "display_title": f"pipeline block / {index + 10}",
        }
        for index, status in enumerate(["completed", "completed", "completed", "queued"], start=6)
    ]
    (tmp_path / "block-runs.json").write_text(
        json.dumps({"workflow_runs": [dict(r, id=r["id"] + 10) for r in records] + skipped})
    )
    (tmp_path / "block-easylist-runs.json").write_text(
        json.dumps({"workflow_runs": [dict(r, id=r["id"] + 16) for r in records]})
    )


def _write_cleanup_history(tmp_path: Path, scenario: str) -> None:
    constrained_budget = scenario.startswith("budget-")
    active_run = 29 if constrained_budget else 27
    cleanup_records = [
        {
            "id": run_id,
            "run_number": run_id - 12,
            "status": "in_progress" if run_id == active_run else "completed",
            "conclusion": None if run_id == active_run else "success",
            "created_at": f"2026-12-{run_id:02d}T00:00:00Z",
        }
        for run_id in range(active_run, 20, -1)
    ]
    if scenario == "tied-executed":
        cleanup_records[-1]["created_at"] = cleanup_records[-2]["created_at"]
    elif scenario == "tied-skipped":
        cleanup_records = [record for record in cleanup_records if record["id"] in (27, 26, 25, 23)]
        cleanup_records[-1]["created_at"] = cleanup_records[-2]["created_at"]
    elif scenario == "no-candidates":
        cleanup_records = [record for record in cleanup_records if record["id"] in (27, 24, 22)]
    (tmp_path / "cleanup-runs.json").write_text(json.dumps({"workflow_runs": cleanup_records}))
    skipped_job = {"name": "cleanup", "conclusion": "skipped", "steps": []}
    started_step = {"name": "Set up job", "started_at": "2026-12-22T00:00:00Z"}
    skipped_page = {"jobs": [skipped_job]}
    executed_page = {
        "jobs": [{"name": "cleanup", "conclusion": "success", "steps": [started_step]}]
    }
    completed_pages = {
        21: [executed_page],
        22: [executed_page],
        23: [skipped_page],
        24: [skipped_page, {"jobs": [
            {"name": "cleanup", "conclusion": "failure", "steps": [started_step]},
        ]}],
        25: [{"jobs": [{"name": "cleanup", "conclusion": "cancelled", "steps": []}]}],
        26: [skipped_page],
    }
    if scenario == "budget-before-executed":
        completed_pages.update({24: [skipped_page], 27: [skipped_page], 28: [skipped_page]})
    elif scenario == "budget-after-executed":
        completed_pages.update({27: [executed_page], 28: [skipped_page, executed_page]})
    for run_id, pages in completed_pages.items():
        (tmp_path / f"jobs-{run_id}.json").write_text(json.dumps(pages))
    (tmp_path / "requests-remaining").write_text("6\n" if constrained_budget else "1000\n")


def _install_run_history_api(tmp_path: Path) -> None:
    (tmp_path / "request-budget").write_text(
        """consume_requests() {
    local remaining
    read -r remaining < requests-remaining
    if (( remaining < $1 )); then
        echo "primary rate limit exceeded" >&2
        return 69
    fi
    printf '%s\n' "$((remaining - $1))" > requests-remaining
}
"""
    )
    gh = tmp_path / "gh"
    gh.write_text(
        """#!/bin/bash
set -eu
source ./request-budget
[[ "$GH_TOKEN" == test-token && "$1" == api ]] || exit 90
[[ "$2" =~ ^repos/example/pipeline/actions/runs/([0-9]+)/jobs$ ]] || exit 91
run_id="${BASH_REMATCH[1]}"
[[ "${*:3}" == '--method GET -f filter=all -F per_page=100 --paginate --slurp' ]] || exit 92
printf '%s\n' "$run_id" >> jobs-list-calls
if [[ "$FAIL_LOOKUP" == true && "$run_id" == 24 ]]; then
    echo "jobs request failed" >&2
    exit 69
fi
jobs_path="jobs-$run_id.json"
consume_requests "$(jq 'length' "$jobs_path")"
cat "$jobs_path"
"""
    )
    gh.chmod(0o700)
    curl = tmp_path / "curl"
    curl.write_text(
        """#!/bin/bash
set -eu
source ./request-budget
case "${!#}" in
  */workflows/direct.yml/runs[?]*) cat direct-runs.json ;;
  */workflows/block.yml/runs[?]*) cat block-runs.json ;;
  */workflows/block_easylist.yml/runs[?]*) cat block-easylist-runs.json ;;
  */workflows/275454812/runs[?]*) cat codeql-runs.json ;;
  */workflows/260742063/runs[?]*) cat dependabot-runs.json ;;
  */workflows/pipeline-run-cleanup.yml/runs[?]*)
    printf '%s\n' "${!#}" >> cleanup-list-calls
    for ((index = 1; index < $#; index++)); do
        if [[ "${!index}" == -D ]]; then
            index=$((index + 1))
            printf 'HTTP/2 200\r\nx-ratelimit-remaining: %s\r\n\r\n' \
                "$(cat requests-remaining)" > "${!index}"
            break
        fi
    done
    cat cleanup-runs.json
    ;;
  */actions/runs/*)
    url="${!#}"
    if (( ${url##*/} >= 21 )); then
        consume_requests 1
    fi
    printf '%s\n' "$url" >> deleted-runs
    ;;
  *) exit 90 ;;
esac
"""
    )
    curl.chmod(0o700)


@pytest.mark.parametrize(
    ("scenario", "cleanup_deletions", "expected_lookups"),
    [
        ("newer-skipped", ["23", "21"], ["26", "25", "24", "23", "22"]),
        ("lookup-failure", [], ["26", "25", "24"]),
        ("tied-executed", ["23", "21"], ["26", "25", "24", "23", "22"]),
        ("tied-skipped", ["23"], ["26", "25", "23"]),
        ("no-candidates", [], []),
        ("budget-before-executed", ["26"], ["28", "27", "26"]),
        ("budget-after-executed", ["26", "25", "24"], ["28", "27"]),
    ],
)
def test_run_history_cleanup_preserves_processing_and_executed_cleanup_runs(
    project_root: Path, tmp_path: Path, scenario: str, cleanup_deletions: list[str],
    expected_lookups: list[str],
) -> None:
    """Preserve completed work alongside existing retention and active runs."""
    cleanup = _load_job(project_root, "pipeline-run-cleanup.yml", "cleanup")
    step = next(
        step for step in cleanup["steps"] if step["name"] == "Delete stale workflow runs"
    )
    _write_pipeline_run_history(tmp_path)
    _write_cleanup_history(tmp_path, scenario)
    dynamic_deletions = []
    for name, offset in (("codeql", 100), ("dependabot", 200)):
        runs = []
        if scenario == "newer-skipped":
            runs = [
                dict(run, id=run["id"] + offset)
                for run in json.loads((tmp_path / "direct-runs.json").read_text())["workflow_runs"]
            ]
            dynamic_deletions.append(str(offset + 1))
        (tmp_path / f"{name}-runs.json").write_text(json.dumps({"workflow_runs": runs}))
    _install_run_history_api(tmp_path)
    result = _run_step(
        tmp_path,
        step["run"].replace("${{ github.api_url }}", "https://example.invalid"),
        GITHUB_TOKEN="test-token",
        TMPDIR=str(tmp_path),
        FAIL_LOOKUP="true" if scenario in ("lookup-failure", "no-candidates") else "false",
        **cleanup["env"],
    )
    if scenario == "lookup-failure":
        assert result.returncode != 0
        assert "jobs request failed" in result.stderr
    else:
        assert result.returncode == 0, result.stderr
    assert (tmp_path / "deleted-runs").read_text().splitlines() == [
        f"https://example.invalid/repos/example/pipeline/actions/runs/{run_id}"
        for run_id in ["1", "11", "16", "17", *cleanup_deletions, *dynamic_deletions]
    ]
    lookups_path = tmp_path / "jobs-list-calls"
    lookups = lookups_path.read_text().splitlines() if lookups_path.exists() else []
    assert lookups == expected_lookups
    assert (tmp_path / "cleanup-list-calls").read_text().splitlines() == [
        "https://example.invalid/repos/example/pipeline/actions/workflows/"
        "pipeline-run-cleanup.yml/runs?per_page=100&page=1",
    ]


@pytest.mark.parametrize(("profile", "attempt"), [("direct", "1"), ("block", "2")])
def test_run_attempt_disambiguates_diagnostics(
    project_root: Path, tmp_path: Path, profile: str, attempt: str
) -> None:
    """Verify diagnostic artifact filenames use the run attempt as a prefix."""
    step = _pipeline_step(project_root, "prepare_run", "identity")
    result = _run_step(
        tmp_path, step["run"],
        CONFIG_PATH=f"config/{profile}.yaml", GITHUB_RUN_ID="123", GITHUB_RUN_ATTEMPT=attempt,
    )
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "outputs").read_text() == f"profile={profile}\nprepare_attempt={attempt}\n"
    prepare = _load_job(project_root, "_run-pipeline.yml", "prepare_run")
    stage = next(
        step
        for step in prepare["steps"]
        if step.get("name") == "Stage Prepare diagnostics for upload"
    )
    log = tmp_path / "prepare.log"
    log.write_text("Prepare diagnostic\n")
    result = _run_step(
        tmp_path, stage["run"],
        GITHUB_RUN_ATTEMPT=attempt, DIAGNOSTIC_PATHS=stage["env"]["DIAGNOSTIC_PATHS"],
    )
    assert result.returncode == 0, result.stderr
    assert {path.name for path in tmp_path.glob("*.log")} == {
        "prepare.log",
        f"attempt-{attempt}-prepare.log",
    }
    assert (tmp_path / f"attempt-{attempt}-prepare.log").read_bytes() == b"Prepare diagnostic\n"
    for job in ("prepare_run", "run_workers", "aggregate_and_publish"):
        steps = _load_job(project_root, "_run-pipeline.yml", job)["steps"]
        uploads = [
            step for step in steps
            if step.get("uses") == "actions/upload-artifact@v7"
            and (step.get("continue-on-error") or job == "aggregate_and_publish")
        ]
        assert uploads
        for upload in uploads:
            assert upload["with"]["path"].startswith("attempt-${{ github.run_attempt }}-")
