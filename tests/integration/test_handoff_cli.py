"""Check workflow handoff restore identity through the actual CLI."""

import json
from pathlib import Path
import subprocess

import pytest
import yaml

from tests.support.handoff_test_support import empty_source_item_index

from workflow_pipeline.pipeline_run.handoff_io import write_csv, write_json
from workflow_pipeline.paths import PathLayout
from workflow_pipeline.pipeline_run.handoffs import stage_worker_inputs


def _write_prepare_aggregate_fixture(archive: Path, batch_id: str) -> None:
    """Write a minimal valid prepare-to-aggregate archive."""
    state = PathLayout(archive).workflow_state
    write_json(
        state.batch_root(batch_id=batch_id) / "aggregate-input-manifest.json",
        {
            "batch_id": batch_id,
            "config_name": "block",
            "excluded_source_hosts": [],
            "preparation_terminal_rows": [],
            "output": {
                "filtered": [
                    {"path": "output/filtered/block.txt", "format": "plain"}
                ],
                "unactionable": "output/unactionable/block.txt",
                "review": "output/review/block.csv",
            },
        },
    )
    write_csv(state.batch_worker_ids_path(batch_id=batch_id), ("worker_id",), [])
    write_csv(
        state.batch_manual_domains_path(batch_id=batch_id),
        ("host", "registrable_domain_present", "registrable_domain"),
        [],
    )
    source_items = state.batch_source_items_path(batch_id=batch_id)
    source_items.parent.mkdir(parents=True, exist_ok=True)
    source_items.write_text("", encoding="utf-8")
    write_json(
        state.batch_source_item_index_path(batch_id=batch_id),
        empty_source_item_index(batch_id),
    )
    source_item_diagnostics = state.batch_source_item_diagnostics_path(
        batch_id=batch_id
    )
    source_item_diagnostics.write_text("", encoding="utf-8")


def _write_prepare_worker_fixture(
    archive: Path, *, batch_id: str, worker_id: str
) -> None:
    """Write a minimal prepare-to-worker archive with a known config name."""
    state = PathLayout(archive).workflow_state
    write_json(
        state.prepare_worker_config_path(batch_id=batch_id, worker_id=worker_id),
        {
            "batch_id": batch_id,
            "worker_id": worker_id,
            "config_name": "block",
            "runtime_spec": {},
            "prepared_metadata": {},
        },
    )


@pytest.mark.parametrize(("config_name", "succeeds"), [("block", True), ("other", False)])
def test_aggregate_restore_cli_checks_configuration_identity(
    tmp_path: Path, project_root: Path, config_name: str, succeeds: bool
) -> None:
    """Pass the workflow's expected configuration through the actual CLI."""
    archive = tmp_path / "archive"
    state_root = tmp_path / "restored"
    batch_id = "batch-123-attempt-1"
    _write_prepare_aggregate_fixture(archive, batch_id)
    invocation = [
        str(project_root / "src/pipeline_run.py"),
        "handoff-restore",
        "--state-root", str(state_root),
        "--handoff", "prepare-aggregate",
        "--batch-id", batch_id,
        "--config-name", config_name,
        "--archive", str(archive),
    ]
    result = subprocess.run(
        invocation, cwd=project_root, capture_output=True, text=True, check=False
    )
    state = PathLayout(state_root).workflow_state
    restored = state.batch_root(batch_id=batch_id) / "aggregate-input-manifest.json"
    assert (result.returncode == 0) is succeeds, result.stderr
    assert restored.is_file() is succeeds
    if not succeeds:
        assert "handoff identity mismatch" in result.stderr
    workflow = (project_root / ".github/workflows/_pipeline-run-batch.yml").read_text(
        encoding="utf-8"
    )
    assert '--config-name "${{ inputs.config_name }}"' in workflow


@pytest.mark.parametrize(("config_name", "succeeds"), [("block", True), ("other", False)])
def test_worker_restore_cli_checks_configuration_identity(
    tmp_path: Path, project_root: Path, config_name: str, succeeds: bool
) -> None:
    """Worker restore rejects a prepared bundle from a different config."""
    archive = tmp_path / "archive"
    state_root = tmp_path / "restored"
    batch_id = "batch-123-attempt-1"
    worker_id = "worker-1"
    _write_prepare_worker_fixture(
        archive, batch_id=batch_id, worker_id=worker_id
    )
    invocation = [
        str(project_root / "src/pipeline_run.py"),
        "handoff-restore",
        "--state-root", str(state_root),
        "--handoff", "prepare-worker",
        "--batch-id", batch_id,
        "--worker-id", worker_id,
        "--config-name", config_name,
        "--archive", str(archive),
    ]
    result = subprocess.run(
        invocation, cwd=project_root, capture_output=True, text=True, check=False
    )
    worker_path = Path(".workflow_state") / "batches" / batch_id / "workers" / worker_id
    assert (result.returncode == 0) is succeeds, result.stderr
    if succeeds:
        restored = state_root / worker_path
        assert {member.name for member in restored.iterdir()} == {"worker-input-manifest.json"}
        for member in restored.iterdir():
            assert member.read_bytes() == (archive / worker_path / member.name).read_bytes()
    else:
        assert "handoff identity mismatch" in result.stderr
        assert not state_root.exists()

    workflow = (
        project_root / ".github/workflows/_pipeline-run-batch.yml"
    ).read_text(encoding="utf-8")
    worker_restore = (
        "--state-root . --handoff prepare-worker \\\n"
        "            --batch-id \"${{ needs.prepare_run.outputs.batch_id }}\" \\\n"
        "            --worker-id \"${{ matrix.worker_id }}\" "
        "--config-name \"${{ inputs.config_name }}\" \\\n"
        "            --archive .tmp/worker-input"
    )
    assert worker_restore in workflow


def test_workflow_uses_exact_names_for_worker_input_and_aggregate_handoffs(
    tmp_path: Path, project_root: Path,
) -> None:
    """Match the downloader and aggregate correlation to their artifact producers."""
    workflow_path = project_root / ".github/workflows/_pipeline-run-batch.yml"
    jobs = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))["jobs"]
    prepare = {step.get("name"): step for step in jobs["prepare_run"]["steps"]}
    workers = {step.get("name"): step for step in jobs["run_workers"]["steps"]}
    aggregate = {
        step.get("name"): step for step in jobs["aggregate_and_publish"]["steps"]
    }

    assert jobs["run_workers"]["strategy"]["matrix"] == {
        "worker_id": "${{ fromJSON(needs.prepare_run.outputs.worker_ids_json) }}",
    }
    batch_id = "batch-123-attempt-2"
    worker_ids = ["worker-01", "worker-02", "worker-03"]
    for worker_id in worker_ids:
        _write_prepare_worker_fixture(tmp_path, batch_id=batch_id, worker_id=worker_id)
    worker_ids_json = json.dumps(worker_ids)
    stage_worker_inputs(
        state_root=tmp_path,
        batch_id=batch_id,
        worker_ids_json=worker_ids_json,
        destination=tmp_path / ".tmp/worker-inputs",
    )
    generate = prepare["Validate staged worker inputs and generate upload steps"]["run"]
    generate = generate.replace(
        "./src/pipeline_run.py", str(project_root / "src/pipeline_run.py")
    )
    generate = generate.replace("${{ steps.identity.outputs.batch_id }}", batch_id)
    generate = generate.replace("${{ steps.validate.outputs.worker_ids_json }}", worker_ids_json)
    result = subprocess.run(
        ["bash", "-eo", "pipefail", "-c", generate],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    upload = prepare["Upload worker input artifacts"]["uses"]
    action = yaml.safe_load((tmp_path / upload / "action.yml").read_text(encoding="utf-8"))
    assert [
        (step["uses"], step["with"]["name"]) for step in action["runs"]["steps"]
    ] == [
        ("actions/upload-artifact@v7", f"prepare-to-worker_{worker_id}_{batch_id}")
        for worker_id in worker_ids
    ]
    assert workers["Download worker input artifact"]["uses"] == "actions/download-artifact@v8"
    assert workers["Download worker input artifact"]["with"] == {
        "name": (
            "prepare-to-worker_${{ matrix.worker_id }}_"
            "${{ needs.prepare_run.outputs.batch_id }}"
        ),
        "path": ".tmp/worker-input",
    }
    assert prepare["Upload prepared batch artifact"]["with"]["name"] == (
        "prepare-to-aggregate_${{ steps.identity.outputs.batch_id }}"
    )
    assert aggregate["Download prepared batch artifact"]["with"]["name"] == (
        "prepare-to-aggregate_${{ needs.prepare_run.outputs.batch_id }}"
    )
    assert aggregate["Select and download worker bundles"]["run"].startswith(
        "./src/pipeline_run.py collect-worker-results "
    )
    assert workers["Upload worker bundle"]["with"]["name"] == (
        "worker-to-aggregate_${{ matrix.worker_id }}_"
        "${{ needs.prepare_run.outputs.batch_id }}"
    )
