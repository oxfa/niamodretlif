"""Exercise the workflow's worker result handling with controlled CLI output."""

import json
import os
from pathlib import Path
import subprocess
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
                'init',
                'initialize-worker-statuses',
                {'conclusion': 'success'},
                0,
                'overall_conclusion=success',
                '',
            ),
            id='init-success',
        ),
        pytest.param(
            _StepCase(
                'init',
                'initialize-worker-statuses',
                {
                    'conclusion': 'failure',
                    'failure_reason': 'manifest missing\nfor worker',
                    'status_recording_error': 'disk full',
                },
                0,
                'overall_conclusion=failure',
                'manifest missing for worker; additionally, failure status could not '
                'be recorded: disk full',
            ),
            id='init-failure',
        ),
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
                    'status_recording_error': 'disk full',
                },
                1,
                'overall_conclusion=failure',
                'worker input failed validation; failure status could not be recorded: disk full',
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
        pytest.param(
            _StepCase(
                'finalize_handoff',
                'finalize-worker-aggregate-handoff',
                {'handoff_finalized': True},
                0,
                'handoff_finalized=true',
                '',
            ),
            id='finalize-handoff-success',
        ),
        pytest.param(
            _StepCase(
                'finalize_handoff',
                'finalize-worker-aggregate-handoff',
                {'handoff_finalized': False},
                1,
                'handoff_finalized=false',
                'worker handoff finalization failed (exit status 1): stub CLI diagnostic ',
            ),
            id='finalize-handoff-stderr-fallback',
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
        'printf "%s\\n" "$PIPELINE_RESULT"\n'
        'printf "%s\\n" "stub CLI diagnostic" >&2\n'
        'exit "$PIPELINE_EXIT_STATUS"\n',
        encoding="utf-8",
    )
    stub.chmod(0o700)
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


def _worker_step_script(project_root: Path, step_id: str) -> str:
    workflow_path = project_root / ".github/workflows/_pipeline-run-batch.yml"
    workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
    steps = workflow["jobs"]["run_workers"]["steps"]
    script = next(step["run"] for step in steps if step.get("id") == step_id)
    expressions = {
        "needs.prepare_run.outputs.batch_id": "batch-123-attempt-1",
        "matrix.worker_id": "worker-1",
        "inputs.worker_log_level": "debug",
        "needs.prepare_run.outputs.worker_runtime_budget_seconds": "60",
    }
    for expression, value in expressions.items():
        script = script.replace(f"${{{{ {expression} }}}}", value)
    return script
