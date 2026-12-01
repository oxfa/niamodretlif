"""Exercise the workflow's worker result handling with controlled CLI output."""

import json
import os
import subprocess
from pathlib import Path
from typing import NamedTuple

import pytest
import yaml


class _StepCase(NamedTuple):
    """CLI input and expected workflow outputs for one worker step."""

    step_id: str
    command: str
    payload: dict[str, str | bool | None]
    exit_status: int
    status_output: str
    error_reason: str


@pytest.mark.parametrize(
    "case",
    [
        pytest.param(
            _StepCase(
                'process',
                'worker',
                {'overall_conclusion': 'success', 'error_reason': None},
                0,
                'overall_conclusion=success',
                '',
            ),
            id='process-success',
        ),
        pytest.param(
            _StepCase(
                'process',
                'worker',
                {
                    'overall_conclusion': 'failure',
                    'error_reason': 'worker input failed\nvalidation',
                    'handoff_recording_error': 'disk full',
                },
                1,
                'overall_conclusion=failure',
                'worker input failed validation; terminal result could not be recorded: disk full',
            ),
            id='process-failure',
        ),
        pytest.param(
            _StepCase(
                'process',
                'worker',
                {'overall_conclusion': 'failure', 'error_reason': None},
                1,
                'overall_conclusion=failure',
                'worker command failed (exit status 1): stub CLI diagnostic ',
            ),
            id='process-stderr-fallback',
        ),
    ],
)
def test_worker_step_exports_cli_result(
    tmp_path: Path, case: _StepCase, project_root: Path
) -> None:
    """Write the lifecycle outputs and return the CLI's exit status."""
    script = _worker_step_script(project_root, case.step_id)

    stub = tmp_path / "src" / "pipeline_run.py"
    stub.parent.mkdir()
    stub.write_text(
        '#!/bin/bash\n'
        'test "$1" = "$PIPELINE_COMMAND" || exit 64\n'
        '[[ " $* " == *" --prepare-to-worker-handoff handoffs/prepare-to-worker-01.json "* ]] || exit 64\n'
        '[[ " $* " == *" --worker-to-aggregate-handoff handoffs/worker-01-to-aggregate.json "* ]] || exit 64\n'
        '[[ " $* " == *" --worker-cache $WORKER_CACHE_PATH "* ]] || exit 64\n'
        '[[ " $* " != *" --baseline-cache "* ]] || exit 64\n'
        'test -f "$WORKER_CACHE_PATH" || exit 65\n'
        'printf "%s\\n" "$PIPELINE_RESULT"\n'
        'printf "%s\\n" "stub CLI diagnostic" >&2\n'
        'exit "$PIPELINE_EXIT_STATUS"\n',
        encoding="utf-8",
    )
    stub.chmod(0o700)
    cache_path = "worker-cache.sqlite3"
    cache = tmp_path / cache_path
    cache.write_text("restored cache", encoding="utf-8")
    output = tmp_path / "github-output"
    result = subprocess.run(
        ["bash", "--noprofile", "--norc", "-c", script],
        cwd=tmp_path,
        env={
            "PATH": os.environ["PATH"],
            "GITHUB_OUTPUT": str(output),
            "PIPELINE_COMMAND": case.command,
            "PIPELINE_RESULT": json.dumps(case.payload),
            "PIPELINE_EXIT_STATUS": str(case.exit_status),
            "HANDOFFS_DIR": "handoffs",
            "WORKER_CACHE_PATH": cache_path,
            **_worker_log_environment(project_root),
        },
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == case.exit_status, result.stderr
    assert output.read_text(encoding="utf-8").splitlines() == [
        case.status_output,
        f"error_reason={case.error_reason}",
    ]
    assert (tmp_path / "worker-01.log").read_text() == "stub CLI diagnostic\n"
    assert not (tmp_path / "worker.stderr").exists()
    assert cache.read_text(encoding="utf-8") == "restored cache"


def test_worker_restores_single_merged_database_before_opening_its_cache(project_root: Path) -> None:
    path = project_root / ".github/workflows/_pipeline-run-batch.yml"
    workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
    job = workflow["jobs"]["run_workers"]
    assert workflow["env"]["MERGED_WORKER_CACHE_PATH"] == "worker-cache-merged.sqlite3"
    assert job["env"]["WORKER_CACHE_PATH"] == "worker-cache.sqlite3"
    restore = next(step for step in job["steps"] if step.get("id") == "restore_worker_cache")
    assert restore["with"]["path"] == "${{ env.MERGED_WORKER_CACHE_PATH }}"
    prepare = next(step for step in job["steps"] if step.get("id") == "prepare_worker_cache")
    run = next(step for step in job["steps"] if step.get("id") == "process")
    assert job["steps"].index(restore) < job["steps"].index(prepare) < job["steps"].index(run)
    assert '--worker-cache "$WORKER_CACHE_PATH"' in run["run"]


def _worker_log_environment(project_root: Path) -> dict[str, str]:
    workflow_path = project_root / ".github/workflows/_pipeline-run-batch.yml"
    job = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))["jobs"]["run_workers"]
    return {
        key: value.replace("${{ matrix.worker_id }}", "worker-01")
        for key, value in job["env"].items()
        if key in {"WORKER_LOG_PATH", "WORKER_CACHE_LOG_PATH"}
    }


def _worker_step_script(project_root: Path, step_id: str) -> str:
    workflow_path = project_root / ".github/workflows/_pipeline-run-batch.yml"
    workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
    steps = workflow["jobs"]["run_workers"]["steps"]
    script = next(step["run"] for step in steps if step.get("id") == step_id)
    expressions = {
        "needs.prepare_run.outputs.batch_id": "batch-123-attempt-1",
        "matrix.worker_id": "worker-01",
        "inputs.worker_log_level": "debug",
        "needs.prepare_run.outputs.worker_runtime_budget_seconds": "60",
    }
    for expression, value in expressions.items():
        script = script.replace(f"${{{{ {expression} }}}}", value)
    return script
