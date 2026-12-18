"""Exercise Prepare and Aggregate workflow steps with offline fixtures."""

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.support.workflow_step_support import run_bash_step
from workflow_pipeline.pipeline_run.commands import main
from workflow_pipeline.pipeline_run.settings import default_worker_ids


@pytest.fixture(name="jobs")
def workflow_jobs(project_root: Path) -> dict[str, Any]:
    """Load the actual reusable workflow."""
    path = project_root / ".github/workflows/_run-pipeline.yml"
    return yaml.safe_load(path.read_text(encoding="utf-8"))["jobs"]


def test_prepare_has_direct_upload_steps_for_all_worker_slots(jobs: dict[str, Any]) -> None:
    """Verify prepare has direct upload steps for all worker slots."""
    steps = jobs["prepare_run"]["steps"]
    uploads = [step for step in steps if "UPLOAD_WORKER_ID" in step.get("env", {})]
    validate = next(step for step in steps if step.get("id") == "validate")
    last_slot = validate["env"]["LAST_WORKER_SLOT"]
    assert uploads[-1]["env"]["UPLOAD_WORKER_ID"] == last_slot
    assert [step["env"]["UPLOAD_WORKER_ID"] for step in uploads] == default_worker_ids(
        int(last_slot.removeprefix("worker-"))
    )
    path = (
        "fromJSON(steps.prepare_handoffs.outputs.prepare_to_worker_handoff_paths)"
        "[env.UPLOAD_WORKER_ID]"
    )
    for step in uploads:
        assert step["uses"] == "actions/upload-artifact@v7"
        assert step["if"] == "${{ " + path + " }}"
        assert step["with"] == {
            "archive": False,
            "path": (
                "${{ env.HANDOFFS_DIR }}/prepare-to-${{ env.UPLOAD_WORKER_ID }}-"
                "attempt-${{ github.run_attempt }}.json"
            ),
            "if-no-files-found": "error",
        }
    assert all(not step.get("uses", "").startswith("./") for step in steps)


def test_v7_uploads_transfer_one_raw_file_using_its_filename(
    project_root: Path,
) -> None:
    """Verify v7 uploads transfer one raw file with its filename as the artifact name."""
    workflows = (project_root / ".github/workflows").glob("*.yml")
    uploads = [
        step
        for workflow in workflows
        for job in yaml.safe_load(workflow.read_text(encoding="utf-8"))["jobs"].values()
        for step in job.get("steps", [])
        if step.get("uses") == "actions/upload-artifact@v7"
    ]
    assert uploads
    for step in uploads:
        assert step["with"]["archive"] is False
        assert "name" not in step["with"]
        assert len(step["with"]["path"].splitlines()) == 1


@pytest.mark.parametrize(
    "case",
    [
        pytest.param(("", "", "valid", "valid", 0), id="no-secrets"),
        pytest.param(("ipinfo-fixture", "", "valid", "valid", 0), id="ipinfo-only"),
        pytest.param(("", "publish-fixture", "valid", "valid", 0), id="publish-only"),
        pytest.param(("ipinfo-fixture", "publish-fixture", "valid", "valid", 0), id="both"),
        pytest.param(
            ("ipinfo-fixture", "publish-fixture", "401", "valid", 1), id="ipinfo-rejected"
        ),
        pytest.param(
            ("ipinfo-fixture", "publish-fixture", "valid", "401", 1), id="publish-rejected"
        ),
        pytest.param(("ipinfo-fixture", "", "malformed", "valid", 1), id="malformed-body"),
        pytest.param(
            ("", "publish-fixture", "valid", "malformed", 1), id="malformed-github-body"
        ),
        pytest.param(("ipinfo-fixture", "", "429", "valid", 1), id="rate-limited"),
        pytest.param(("", "publish-fixture", "valid", "transport", 1), id="transport"),
        pytest.param((" ", "publish-fixture", "valid", "valid", 1), id="blank-present-secret"),
    ],
)
def test_actions_checks_configured_api_tokens(
    tmp_path: Path, jobs: dict[str, Any], case: tuple[str, str, str, str, int],
) -> None:
    """Check every supplied secret through the real Bash step and offline HTTP fixtures."""
    ipinfo, publish, ipinfo_response, publish_response, exit_status = case
    secret = "${{ secrets.IPINFO_API_TOKEN }}"
    probe = next(
        step for step in jobs["prepare_run"]["steps"]
        if secret in step.get("env", {}).values()
    )
    _install_api_probe_transport(tmp_path)
    result = subprocess.run(
        ["bash", "--noprofile", "--norc", "-c", probe["run"]],
        cwd=tmp_path,
        env={
            "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}",
            "GITHUB_API_URL": "https://example.invalid",
            "IPINFO_API_TOKEN": ipinfo,
            "PIPELINE_PUBLISH_TOKEN": publish,
            "TEST_IPINFO_RESPONSE": ipinfo_response,
            "TEST_PUBLISH_RESPONSE": publish_response,
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == exit_status, result
    _assert_api_probe_requests(tmp_path, ipinfo, publish, result)


def _assert_api_probe_requests(
    tmp_path: Path, ipinfo: str, publish: str, result: subprocess.CompletedProcess[str],
) -> None:
    expected_names = []
    for name, token, url in (
        ("ipinfo", ipinfo, "https://api.ipinfo.io/lite/1.1.1.1"),
        ("publish", publish, "https://example.invalid/rate_limit"),
    ):
        if not token.strip():
            assert not (tmp_path / f"{name}-auth").exists()
            continue
        expected_names.append(name)
        assert (tmp_path / f"{name}-auth").read_text().splitlines() == [
            f"Authorization: Bearer {token.strip()}"
        ]
        arguments = (tmp_path / f"{name}-arguments").read_text().splitlines()
        assert arguments[-1] == url and "10" in arguments
        assert token.strip() not in "\n".join(arguments)
        assert token.strip() not in result.stdout + result.stderr
    requests = tmp_path / "curl-requests"
    assert (requests.read_text().splitlines() if requests.exists() else []) == expected_names


def _install_api_probe_transport(directory: Path) -> None:
    """Provide a separate fixture response and request record for each endpoint."""
    curl = directory / "curl"
    curl.write_text(
        """#!/bin/bash
case "${!#}" in
  https://api.ipinfo.io/lite/1.1.1.1)
    name=ipinfo
    response=$TEST_IPINFO_RESPONSE
    body='{"country_code":"US"}'
    ;;
  https://example.invalid/rate_limit)
    name=publish
    response=$TEST_PUBLISH_RESPONSE
    body='{"resources":{"core":{"limit":5000}}}'
    ;;
  *) exit 90 ;;
esac
printf '%s\n' "$name" >> curl-requests
cat > "$name-auth"
printf '%s\n' "$@" > "$name-arguments"
case "$response" in
  valid) printf '%s\n200' "$body" ;;
  malformed) printf '{}\n200' ;;
  transport) exit 28 ;;
  *) printf '{}\n%s' "$response" ;;
esac
""",
        encoding="utf-8",
    )
    curl.chmod(0o700)


def test_actions_credential_gate_precedes_prepare(jobs: dict[str, Any]) -> None:
    """Only the probe step receives the credential pair and gates preparation."""
    prepare = jobs["prepare_run"]
    steps = {step.get("name"): step for step in prepare["steps"]}
    probe = steps["Check configured API tokens"]
    assert probe["env"] == {
        "IPINFO_API_TOKEN": "${{ secrets.IPINFO_API_TOKEN }}",
        "PIPELINE_PUBLISH_TOKEN": "${{ secrets.PIPELINE_PUBLISH_TOKEN }}",
    }
    assert set(probe["env"]).isdisjoint(prepare["env"])
    assert not probe.get("if") and not probe.get("continue-on-error")
    assert list(steps).index("Check configured API tokens") < list(steps).index(
        "Write Prepare handoffs"
    )


def test_prepare_takes_the_count_and_supplies_the_matrix_roster(jobs: dict[str, Any]) -> None:
    """Verify prepare takes the count and supplies the matrix roster."""
    prepare = jobs["prepare_run"]
    steps = {step.get("id"): step for step in prepare["steps"]}
    assert prepare["outputs"]["prepare_attempt"] == "${{ steps.identity.outputs.prepare_attempt }}"
    assert prepare["outputs"]["prepared_profile"] == "${{ steps.identity.outputs.profile }}"
    assert prepare["outputs"].keys() == {
        "config_name", "worker_cache_key", "max_parallel_workers", "worker_ids_json",
        "worker_runtime_budget_seconds", "target_branch", "source_sha", "prepare_attempt",
        "prepared_profile",
    }
    assert steps["prepare_handoffs"]["env"]["WORKER_COUNT"] == (
        "${{ steps.validate.outputs.worker_count }}"
    )
    assert prepare["outputs"]["worker_ids_json"] == (
        "${{ steps.prepare_handoffs.outputs.worker_ids_json }}"
    )
    assert jobs["run_workers"]["strategy"]["matrix"]["worker_id"] == (
        "${{ fromJSON(needs.prepare_run.outputs.worker_ids_json) }}"
    )
    script = steps["prepare_handoffs"]["run"]
    assert '--worker-count "$WORKER_COUNT"' in script


@pytest.mark.parametrize(
    ("state", "status"),
    [("aggregated", 0), ("failed", 1), ("", 23)],
)
def test_aggregate_runs_one_barrier_and_exports_result_before_exit(
    tmp_path: Path, jobs: dict[str, Any], state: str, status: int,
) -> None:
    """Verify aggregate runs one barrier and exports result before exit."""
    steps = jobs["aggregate_and_publish"]["steps"]
    aggregate = next(step for step in steps if step.get("name") == "Aggregate pipeline outputs")
    stub = tmp_path / "src" / "pipeline_run.py"
    stub.parent.mkdir()
    stub.write_text(
        "#!/bin/bash\n"
        'printf "%s\\n" "$1" >> aggregate-invocations\n'
        'test "$1" = aggregate || exit 64\n'
        '[[ " $* " == *" --prepare-to-aggregate-handoff $HANDOFFS_DIR/prepare-to-aggregate.json "*'
        ' ]] || exit 64\n'
        '[[ " $* " == *" --worker-handoffs-dir $HANDOFFS_DIR "* ]] || exit 64\n'
        '[[ " $* " == *" --merged-worker-cache-path $MERGED_WORKER_CACHE_PATH "* ]] || exit 64\n'
        'while [ "$#" -gt 0 ] && [ "$1" != --publish-output-dir ]; do shift; done\n'
        'test "$#" -ge 2 && test "$2" = "$PUBLISH_WORKTREE" || exit 65\n'
        'if [ -n "$FIXTURE_STATE" ]; then printf \'{"state":"%s"}\\n\' "$FIXTURE_STATE"; fi\n'
        'printf "%s\\n" "aggregate stderr fixture" >&2\n'
        'exit "$FIXTURE_STATUS"\n'
    )
    stub.chmod(0o700)
    script = aggregate["run"].replace("${{ inputs.aggregate_log_level }}", "warning")
    output_path = tmp_path / "github-output"
    output_path.touch()
    handoffs_directory = Path("handoffs")
    (tmp_path / handoffs_directory).mkdir(parents=True)
    env = {
        "PATH": os.environ["PATH"],
        "AGGREGATE_LOG_PATH": "aggregate.log",
        "MERGED_WORKER_CACHE_PATH": "custom/merged.sqlite3",
        "PUBLISH_WORKTREE": str(tmp_path / "custom worktree"),
        "HANDOFFS_DIR": str(handoffs_directory),
        "GITHUB_OUTPUT": str(output_path),
        "FIXTURE_STATE": state,
        "FIXTURE_STATUS": str(status),
    }
    result = run_bash_step(script, flags=("--noprofile", "--norc"), cwd=tmp_path, env=env)
    assert result.returncode == status, result.stderr
    assert (tmp_path / "aggregate-invocations").read_text().splitlines() == ["aggregate"]
    assert (tmp_path / handoffs_directory).is_dir() == (state != "aggregated")
    assert output_path.read_text().splitlines() == ([f"state={state}"] if state else [])
    report = (tmp_path / "aggregate.json").read_text()
    log = (tmp_path / "aggregate.log").read_text()
    assert "aggregate stderr fixture" in log
    assert "aggregate stderr fixture" not in report
    if state:
        assert json.loads(report) == {"state": state}
        assert report.strip() in log
    else:
        assert report == ""
    assert aggregate["id"] == "aggregate_state"


def test_aggregate_saves_single_merged_database_to_the_worker_restore_path(
    project_root: Path, jobs: dict[str, Any],
) -> None:
    """Verify aggregate saves single merged database to the worker restore path."""
    workflow = project_root / ".github/workflows/_run-pipeline.yml"
    config = yaml.safe_load(workflow.read_text())
    steps = jobs["aggregate_and_publish"]["steps"]
    worker = jobs["run_workers"]
    worker_steps = {step["id"]: index for index, step in enumerate(worker["steps"]) if "id" in step}
    restore = worker["steps"][worker_steps["restore_worker_cache"]]
    save = next(step for step in steps if step.get("uses") == "actions/cache/save@v6")

    assert not any(step.get("uses", "").startswith("actions/cache/restore@") for step in steps)
    assert jobs["prepare_run"]["outputs"]["config_name"] == (
        "${{ steps.prepare_handoffs.outputs.config_name }}"
    )
    for job in (worker, jobs["aggregate_and_publish"]):
        assert job["env"]["CONFIG_NAME"] == "${{ needs.prepare_run.outputs.config_name }}"
    assert restore["with"]["key"] == "${{ needs.prepare_run.outputs.worker_cache_key }}"
    assert restore["if"] == "${{ needs.prepare_run.outputs.worker_cache_key != '' }}"
    assert restore["with"]["fail-on-cache-miss"] is True
    assert "restore-keys" not in restore["with"]
    assert save["with"]["key"] == "${{ steps.inspect_merged_worker_cache.outputs.cache_key }}"
    assert save["with"]["path"] == restore["with"]["path"] == "${{ env.MERGED_WORKER_CACHE_PATH }}"
    assert config["env"]["MERGED_WORKER_CACHE_PATH"] == "worker-cache-merged.sqlite3"
    assert worker["env"]["WORKER_CACHE_PATH"] == "worker-cache.sqlite3"
    assert (
        worker_steps["restore_worker_cache"]
        < worker_steps["prepare_worker_cache"]
        < worker_steps["process"]
    )


@pytest.mark.parametrize(
    ("merged_count", "has_database", "should_save"),
    [(2, True, "true"), (0, True, "false"), (2, False, "false")],
)
def test_aggregate_saves_only_a_cache_with_worker_snapshots(
    tmp_path: Path, jobs: dict[str, Any], merged_count: int, has_database: bool, should_save: str,
) -> None:
    """Verify aggregate saves only a cache with worker snapshots."""
    steps = jobs["aggregate_and_publish"]["steps"]
    inspect = next(step for step in steps if step.get("id") == "inspect_merged_worker_cache")
    save = next(step for step in steps if step.get("uses") == "actions/cache/save@v6")
    assert "steps.inspect_merged_worker_cache.outputs.should_save == 'true'" in save["if"]
    cache = tmp_path / "worker-cache-merged.sqlite3"
    if has_database:
        cache.write_bytes(b"fixture database")
    (tmp_path / "aggregate.json").write_text(json.dumps({
        "state": "aggregated",
        "cache_merge_summary": {"merged_cache_count": merged_count},
    }))
    output = tmp_path / "github-output"
    aggregate_log = tmp_path / "aggregate.log"
    aggregate_log.write_text("Aggregate already ran\n")
    result = subprocess.run(
        ["bash", "-eo", "pipefail", "-c", inspect["run"]],
        cwd=tmp_path,
        env={
            "PATH": os.environ["PATH"],
            "MERGED_WORKER_CACHE_PATH": str(cache),
            "AGGREGATE_LOG_PATH": "aggregate.log",
            "GITHUB_OUTPUT": str(output),
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    lines = output.read_text().splitlines()
    assert lines[0] == f"should_save={should_save}"
    if should_save == "true":
        assert lines[1].startswith("cache_key=worker-cache-")
        assert lines[1].removeprefix("cache_key=worker-cache-").isdigit()
        assert len(lines) == 2
    else:
        assert len(lines) == 1
    assert aggregate_log.read_text().splitlines() == [
        "Aggregate already ran",
        f"merged Worker cache: merged_cache_count={merged_count} should_save={should_save}",
    ]
    assert list(tmp_path.glob("*.log")) == [aggregate_log]


@pytest.fixture(name="publish_steps")
def workflow_publish_steps(jobs: dict[str, Any]) -> dict[str, Any]:
    """Index the Aggregate publish steps by ID for workflow tests."""
    return {step["name"]: step for step in jobs["aggregate_and_publish"]["steps"] if "name" in step}


def _run_publish_step(
    tmp_path: Path,
    step: dict[str, Any],
    expected_calls: list[tuple[list[str], int, str]],
    *,
    cwd: Path,
) -> subprocess.CompletedProcess[str]:
    """Execute the workflow's Bash with a deterministic substitute for Git."""
    stub = tmp_path / "git"
    stub.write_text(
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        "from pathlib import Path\n"
        "log = Path(os.environ['GIT_CALLS'])\n"
        "count = len(log.read_text().splitlines())\n"
        "args = sys.argv[1:]\n"
        "with log.open('a') as f:\n"
        "    print(json.dumps([os.getcwd(), args]), file=f)\n"
        "expected, status, output = json.loads(os.environ['GIT_EXPECTED_CALLS'])[count]\n"
        "if args != expected:\n"
        "    sys.exit(f'unexpected Git call {args!r}, expected {expected!r}')\n"
        "print(output, end='', file=sys.stderr if status else sys.stdout)\n"
        "sys.exit(status)\n",
        encoding="utf-8",
    )
    stub.chmod(0o700)
    calls = tmp_path / "git-calls.jsonl"
    calls.touch()
    output = tmp_path / "github-output"
    output.touch()
    contexts = {
        "${{ needs.prepare_run.outputs.target_branch }}": "publish/generated",
        "${{ needs.prepare_run.outputs.source_sha }}": "source-sha",
        "${{ steps.prepare_publish_worktree.outputs.path }}": str(cwd),
    }
    env: dict[str, str] = {}
    for name, value in step.get("env", {}).items():
        assert isinstance(name, str) and isinstance(value, str)
        env[name] = contexts.get(value, value)
    working_directory = step.get("working-directory")
    resolved_directory: str | Path = tmp_path
    if working_directory is not None:
        assert isinstance(working_directory, str)
        resolved_directory = contexts.get(working_directory, working_directory)
    result = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", step["run"]],
        cwd=resolved_directory,
        env={
            "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}",
            "GIT_CALLS": str(calls),
            "GIT_EXPECTED_CALLS": json.dumps(expected_calls),
            "GITHUB_OUTPUT": str(output),
            "CONFIG_NAME": "direct",
            "GITHUB_RUN_ID": "123",
            "GITHUB_RUN_ATTEMPT": "2",
            "GITHUB_WORKSPACE": str(tmp_path),
            "AGGREGATE_LOG_PATH": "aggregate.log",
            **env,
        },
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    assert [json.loads(line) for line in calls.read_text().splitlines()] == [
        [str(cwd), argv] for argv, _, _ in expected_calls
    ], result.stdout + result.stderr
    return result


def test_publish_job_uses_checkout_credentials(jobs: dict[str, Any]) -> None:
    """Verify publish job uses checkout credentials."""
    publish = jobs["aggregate_and_publish"]
    checkout = next(step for step in publish["steps"] if step.get("uses") == "actions/checkout@v7")
    assert checkout["with"]["token"] == "${{ secrets.PIPELINE_PUBLISH_TOKEN || github.token }}"
    assert checkout["with"].get("persist-credentials", True)
    assert "PIPELINE_PUBLISH_TOKEN" not in publish["env"]
    assert not any("git remote set-url" in step.get("run", "") for step in publish["steps"])


def _expected_worktree_calls(
    worktree: Path, scenario: str,
) -> list[tuple[list[str], int, str]]:
    calls: list[tuple[list[str], int, str]] = []
    target_ref = "refs/remotes/origin/publish/generated"
    if scenario == "occupied-path":
        return calls
    fetch_error = scenario == "fetch-error"
    calls.append((["fetch", "--prune", "origin"], 128 if fetch_error else 0,
                  "fetch failed\n" if fetch_error else ""))
    if not fetch_error:
        missing = scenario == "missing-target"
        ref_error = scenario == "ref-error"
        ref_diagnostic = {
            "missing-target": "reference does not exist\n",
            "ref-error": "ref lookup failed\n",
        }.get(scenario, "")
        calls.append((["show-ref", "--exists", target_ref], 2 if missing else int(ref_error),
                      ref_diagnostic))
        if not ref_error:
            worktree_error = scenario == "worktree-error"
            calls.append(
                (
                    [
                        "worktree",
                        "add",
                        "--detach",
                        str(worktree),
                        "source-sha" if missing else target_ref,
                    ],
                    128 if worktree_error else 0,
                    "worktree creation failed\n" if worktree_error else "",
                )
            )
    return calls


@pytest.mark.parametrize("scenario", ["existing-target", "missing-target", "fetch-error",
                                     "ref-error", "occupied-path", "worktree-error"])
def test_publish_worktree_step_passes_the_prepared_path_to_aggregate(
    tmp_path: Path, publish_steps: dict[str, Any], scenario: str,
) -> None:
    """Verify publish worktree step passes the prepared path to aggregate."""
    prepare = publish_steps["Prepare publish worktree"]
    worktree = tmp_path / ".publish_worktree"
    stale_file = worktree / "old-result.txt"
    if scenario == "occupied-path":
        worktree.mkdir()
        stale_file.write_text("preserve this file")
    calls = _expected_worktree_calls(worktree, scenario)

    result = _run_publish_step(tmp_path, prepare, calls, cwd=tmp_path)
    output = (tmp_path / "github-output").read_text()
    failure = {
        "fetch-error": "fetch failed",
        "ref-error": "ref lookup failed",
        "occupied-path": "Publish worktree path already exists",
        "worktree-error": "worktree creation failed",
    }.get(scenario)
    if failure:
        assert result.returncode != 0
        assert failure in result.stdout + result.stderr
        assert output == ""
        if scenario == "occupied-path":
            assert stale_file.read_text() == "preserve this file"
        return

    assert result.returncode == 0, result.stdout + result.stderr
    target_missing = "true" if scenario == "missing-target" else "false"
    assert output == f"path={worktree}\ntarget_missing={target_missing}\n"
    assert "reference does not exist" not in result.stderr
    for name in ("Aggregate pipeline outputs", "Validate publish candidate sizes"):
        assert publish_steps[name]["env"]["PUBLISH_WORKTREE"] == (
            "${{ steps." + prepare["id"] + ".outputs.path }}"
        )


@pytest.mark.parametrize(
    "scenario", ["changed", "unchanged", "missing", "diff-error", "invalid-report"]
)
def test_publish_commit_stages_only_outputs_and_skips_empty_commits(
    tmp_path: Path, publish_steps: dict[str, Any], scenario: str,
) -> None:
    """Verify publish commit stages only outputs and skips empty commits."""
    worktree = tmp_path / "custom worktree"
    worktree.mkdir()
    filtered = "output/filtered list.txt"
    deleted = "output/deleted review.csv"
    absent = "output/missing.txt"
    (worktree / "output").mkdir()
    (worktree / "output/unrelated.txt").touch()
    calls: list[tuple[list[str], int, str]] = []
    if scenario != "invalid-report":
        if scenario == "missing":
            calls.append((["ls-files", "--", filtered], 0, ""))
        else:
            (worktree / filtered).touch()
        calls.extend([
            (["ls-files", "--", absent], 0, ""),
            (["ls-files", "--", deleted], 0, "" if scenario == "missing" else deleted + "\n"),
        ])
    if scenario in {"changed", "unchanged", "diff-error"}:
        diff_status = {"changed": 1, "unchanged": 0, "diff-error": 128}[scenario]
        calls.extend([
            (["add", "-A", "--", filtered, deleted], 0, ""),
            (["diff", "--cached", "--quiet"], diff_status, ""),
        ])
    if scenario == "changed":
        calls.extend(
            [
                (
                    [
                        "commit", "-m", "pipeline-run(direct): aggregate outputs",
                        "-m", "Run ID: 123\nRun attempt: 2",
                    ],
                    0,
                    "Created commit\n",
                ),
                (["rev-parse", "HEAD"], 0, "commit-sha\n"),
            ]
        )
    (tmp_path / "aggregate.json").write_text(
        (
            '{"final_output_paths":'
            if scenario == "invalid-report"
            else json.dumps(
                {
                    "final_output_paths": {
                        "filtered": [filtered],
                        "unactionable": absent,
                        "review": deleted,
                    },
                }
            )
        ),
        encoding="utf-8",
    )
    result = _run_publish_step(
        tmp_path, publish_steps["Commit aggregate outputs"], calls, cwd=worktree
    )
    report = tmp_path / "aggregate-commit.json"
    output = (tmp_path / "github-output").read_text()
    if scenario in {"diff-error", "invalid-report"}:
        assert result.returncode != 0
        assert not report.exists()
        assert output == ""
    else:
        assert result.returncode == 0, result.stdout + result.stderr
        sha = "commit-sha" if scenario == "changed" else None
        assert json.loads(report.read_text()) == {"commit_sha": sha}
        assert output == f"commit_sha={sha or ''}\n"
        if sha:
            assert "Created commit" in (tmp_path / "aggregate.log").read_text()


def test_push_requires_a_new_commit_or_a_missing_target(publish_steps: dict[str, Any]) -> None:
    """Skip no-op pushes while still publishing newly configured branches."""
    assert publish_steps["Push published state"]["if"] == (
        "${{ steps.commit_aggregate_outputs.outcome == 'success' "
        "&& (steps.commit_aggregate_outputs.outputs.commit_sha != '' "
        "|| steps.prepare_publish_worktree.outputs.target_missing == 'true') }}"
    )


@pytest.mark.parametrize("scenario", ["success", "retry", "exhausted", "fetch-error", "conflict"])
def test_publish_push_retries_with_fetch_and_rebase(
    tmp_path: Path, publish_steps: dict[str, Any], scenario: str,
) -> None:
    """Verify publish push retries with fetch and rebase."""
    worktree = tmp_path / "custom worktree"
    worktree.mkdir()
    target = "publish/generated"
    push = ["push", "origin", f"HEAD:refs/heads/{target}"]
    fetch = ["fetch", "origin", target]
    rebase = ["rebase", f"origin/{target}"]
    rejected = (push, 1, "push rejected\n")
    calls = {
        "success": [(push, 0, "")],
        "retry": [rejected, (fetch, 0, ""), (rebase, 0, ""), (push, 0, "")],
        "exhausted": [rejected, (fetch, 0, ""), (rebase, 0, ""),
                      rejected, (fetch, 0, ""), (rebase, 0, ""), rejected],
        "fetch-error": [rejected, (fetch, 128, "fetch failed\n")],
        "conflict": [rejected, (fetch, 0, ""), (rebase, 1, "rebase conflict\n"),
                     (["rebase", "--abort"], 0, "")],
    }[scenario]
    result = _run_publish_step(tmp_path, publish_steps["Push published state"], calls, cwd=worktree)
    log = (tmp_path / "aggregate.log").read_text()
    if scenario in {"success", "retry"}:
        assert result.returncode == 0, result.stdout + result.stderr
        assert json.loads(next(line for line in log.splitlines() if line.startswith("{"))) == {
            "retries_used": int(scenario == "retry"),
        }
    else:
        assert result.returncode != 0
        assert {
            "exhausted": "push failed after 2 retries",
            "fetch-error": "fetch failed",
            "conflict": "rebase conflict",
        }[scenario] in log


def test_workflow_configures_git_in_the_publish_worktree(jobs: dict[str, Any]) -> None:
    """Verify workflow configures git in the publish worktree."""
    steps = jobs["aggregate_and_publish"]["steps"]
    configure = next(step for step in steps if step.get("name") == "Configure git actor")
    assert configure["working-directory"] == "${{ steps.prepare_publish_worktree.outputs.path }}"
    assert configure["run"].strip().splitlines() == [
        "git config user.name 'github-actions[bot]'",
        "git config user.email '41898282+github-actions[bot]@users.noreply.github.com'",
    ]


@pytest.mark.parametrize("over_limit", [False, True])
def test_inline_publish_sizes_use_the_worktree_and_keep_thresholds(
    jobs: dict[str, Any], tmp_path: Path, over_limit: bool,
) -> None:
    """Verify inline publish sizes use the worktree and keep thresholds."""
    steps = jobs["aggregate_and_publish"]["steps"]
    step = next(s for s in steps if s.get("name") == "Validate publish candidate sizes")
    assert step["env"]["PUBLISH_WORKTREE"] == "${{ steps.prepare_publish_worktree.outputs.path }}"
    worktree = tmp_path / "custom worktree"
    worktree.mkdir()
    mib = 1024 * 1024
    paths = {
        "at warning.txt": 50 * mib,
        "past warning.txt": 50 * mib + 1,
        "review.csv": 100 * mib + int(over_limit),
    }
    for name, size in paths.items():
        with (worktree / name).open("wb") as handle:
            handle.truncate(size)
    (worktree / "directory").mkdir()
    (tmp_path / "aggregate.json").write_text(json.dumps({
        "final_output_paths": {
            "filtered": ["at warning.txt", "past warning.txt", "directory"],
            "unactionable": "missing.txt",
            "review": "review.csv",
        },
    }))
    log, report = tmp_path / "aggregate.log", tmp_path / "publish-size-check.json"
    result = subprocess.run(
        ["bash", "-eo", "pipefail", "-c", step["run"]],
        cwd=tmp_path,
        env={**os.environ, "PUBLISH_WORKTREE": str(worktree), "AGGREGATE_LOG_PATH": str(log)},
        capture_output=True,
        text=True,
        check=False,
    )
    if over_limit:
        assert result.returncode != 0
        assert f"review.csv ({100 * mib + 1} bytes)" in log.read_text()
        assert report.read_text() == ""
    else:
        assert result.returncode == 0, result.stdout + result.stderr
        entries = [{"path": path, "size_bytes": size} for path, size in paths.items()]
        assert json.loads(report.read_text()) == {
            "checked_files": entries,
            "warnings": entries[1:],
            "warning_limit_bytes": 50 * mib,
            "error_limit_bytes": 100 * mib,
        }


@pytest.mark.parametrize(
    ("reason", "escaped"),
    [
        ("", "worker execution or artifact delivery failed"),
        ("worker 100% failed\r\nSee log", "worker 100%25 failed%0D%0ASee log"),
    ],
)
def test_worker_failure_uses_native_step_status_and_reports_reason(
    jobs: dict[str, Any], reason: str, escaped: str,
) -> None:
    """Verify worker failure uses native step status and reports reason."""
    steps = {step.get("id"): step for step in jobs["run_workers"]["steps"]}
    assert not steps["process"].get("continue-on-error")
    assert not steps["upload_worker_result"].get("continue-on-error")
    report = steps["report_worker_failure"]
    assert report["if"] == "${{ failure() }}"
    assert report["env"]["WORKER_FAILURE_REASON"] == "${{ steps.process.outputs.error_reason }}"
    result = subprocess.run(
        ["bash", "-eo", "pipefail", "-c", report["run"]],
        env={**os.environ, "WORKER_FAILURE_REASON": reason, "WORKER_ID": "worker-01"},
        capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines()[0] == f"::error title=Worker worker-01 failed::{escaped}"


@pytest.mark.parametrize(
    ("args", "diagnostic"),
    [
        ([], "required: --worker-count"),
        (["--worker-count", "1.5"], "--worker-count: invalid int value"),
    ],
)
def test_prepare_requires_an_integer_worker_count(
    tmp_path: Path, args: list[str], diagnostic: str, capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify prepare requires an integer worker count."""
    with pytest.raises(SystemExit) as error:
        main([
            "prepare", "--config", str(tmp_path / "direct.yaml"),
            "--prepare-to-aggregate-handoff", str(tmp_path / "handoff.json"),
            "--prepare-to-worker-handoffs-dir", str(tmp_path / "assignments"), *args,
        ])
    assert error.value.code == 2
    assert diagnostic in capsys.readouterr().err
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("has_log", [True, False])
def test_aggregate_stages_only_existing_logs(
    tmp_path: Path, jobs: dict[str, Any], has_log: bool,
) -> None:
    """Attach real diagnostics without creating an artifact for an absent log."""
    job = jobs["aggregate_and_publish"]
    assert job["env"]["AGGREGATE_LOG_PATH"] == "aggregate.log"
    assert "CACHE_LOG_PATH" not in job["env"]
    steps = job["steps"]
    upload = next(step for step in steps if step.get("name") == "Upload aggregate log artifact")
    assert upload["uses"] == "actions/upload-artifact@v7"
    assert upload["if"] == "${{ !cancelled() }}"
    assert upload["continue-on-error"] is True
    assert upload["with"]["if-no-files-found"] == "ignore"
    assert upload["with"]["archive"] is False
    diagnostics = [step for step in steps if step.get("uses") == "actions/upload-artifact@v7"]
    assert [step["with"]["path"] for step in diagnostics] == [
        "attempt-${{ github.run_attempt }}-${{ env.AGGREGATE_LOG_PATH }}"
    ]
    stage = next(
        step for step in steps if step.get("name") == "Stage Aggregate diagnostics for upload"
    )
    assert steps.index(stage) == steps.index(upload) - 1
    assert stage["if"] == "${{ !cancelled() }}"
    assert stage["continue-on-error"] is True
    assert stage["env"]["DIAGNOSTIC_PATHS"] == "${{ env.AGGREGATE_LOG_PATH }}"
    log = tmp_path / "aggregate.log"
    if has_log:
        log.write_bytes(b"Aggregate produced a diagnostic\n")
    result = subprocess.run(
        ["bash", "--noprofile", "--norc", "-c", stage["run"]],
        cwd=tmp_path,
        env={
            "PATH": os.environ["PATH"],
            "DIAGNOSTIC_PATHS": log.name,
            "GITHUB_RUN_ATTEMPT": "1",
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    files = {path.name for path in tmp_path.iterdir()}
    assert files == ({"aggregate.log", "attempt-1-aggregate.log"} if has_log else set())
    if has_log:
        assert (tmp_path / "attempt-1-aggregate.log").read_bytes() == log.read_bytes()
