"""Check independent diagnostics and failed Prepare staging behavior."""

import json
import subprocess
import sys
from argparse import Namespace
from pathlib import Path

import pytest
import yaml

from tests.support.handoff_test_support import BATCH, write_prepared_batch
from workflow_pipeline.pipeline_run.commands import _handle_prepare_batch
from workflow_pipeline.pipeline_run.handoffs import (
    HandoffRequest,
    stage_handoff,
    stage_worker_inputs,
)
from workflow_pipeline.prepare.prepare_to_aggregate_manifest import (
    prepare_aggregate_handoff_path,
)
from workflow_pipeline.prepare.prepare_to_worker_manifest import (
    prepare_worker_handoff_path,
)

WORKER = "worker-01"


@pytest.mark.parametrize(("kind", "filename"), [("worker-log", "worker-01.log"), ("cache-log", "cache.log")])
def test_worker_log_producer_path_cli(tmp_path, project_root, kind, filename):
    result = subprocess.run(
        [sys.executable, str(project_root / "src/pipeline_run.py"), "worker-diagnostic-path",
         "--state-root", str(tmp_path), "--batch-id", BATCH, "--worker-id", WORKER, "--kind", kind],
        cwd=project_root, capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr
    assert Path(result.stdout.strip()) == (
        tmp_path.resolve() / ".debug_artifacts/workers" / BATCH / WORKER / "logs" / filename
    )


def test_prepare_diagnostics_have_their_own_best_effort_upload(project_root):
    jobs = yaml.safe_load((project_root / ".github/workflows/_pipeline-run-batch.yml").read_text())["jobs"]
    data, diagnostics = [
        step for step in jobs["prepare_run"]["steps"]
        if step.get("name") in {"Upload prepared batch artifact", "Upload Prepare diagnostics"}
    ]
    assert data["with"]["if-no-files-found"] == "error"
    assert "if" not in data
    assert diagnostics["if"] == "${{ !cancelled() }}"
    assert diagnostics["continue-on-error"] is True
    assert set(diagnostics["with"]["path"].split()) == {
        "settings.json", "validate-settings.log", "batch.json", "prepare-batch.log",
    }
    assert diagnostics["with"]["if-no-files-found"] == "ignore"


def test_required_stage_rejects_directory_replacing_manifest(tmp_path):
    root = tmp_path / "state"
    path = prepare_aggregate_handoff_path(batch_id=BATCH, state_root=root)
    path.mkdir(parents=True)
    archive = tmp_path / "staged"
    with pytest.raises(ValueError, match="not a regular file"):
        stage_handoff(
            state_root=root, destination=archive,
            request=HandoffRequest("prepare-aggregate", BATCH),
        )
    assert not archive.exists()


@pytest.mark.parametrize("symlink_parent", [False, True])
def test_worker_input_rejects_symlink_escape(tmp_path, symlink_parent):
    root, archive = tmp_path / "state", tmp_path / "staged"
    path = prepare_worker_handoff_path(batch_id=BATCH, worker_id=WORKER, state_root=root)
    external = tmp_path / "external"
    external.mkdir()
    outside = external / path.name
    outside.write_text("{}")
    if symlink_parent:
        path.parent.parent.mkdir(parents=True)
        path.parent.symlink_to(external, target_is_directory=True)
    else:
        path.parent.mkdir(parents=True)
        path.symlink_to(outside)
    with pytest.raises(ValueError, match="symlink"):
        stage_worker_inputs(state_root=root, batch_id=BATCH,
                            worker_ids_json=json.dumps([WORKER]), destination=archive)
    assert not archive.exists()


def test_prepare_retry_invalidates_previous_documents_if_planning_fails(tmp_path):
    write_prepared_batch(tmp_path, config_name="block", worker_ids=[WORKER])
    args = Namespace(worker_count=1, batch_id=BATCH, config="missing.yaml")
    with pytest.raises(ValueError, match="unable to read config file"):
        _handle_prepare_batch(args, tmp_path, tmp_path)
    assert not prepare_aggregate_handoff_path(batch_id=BATCH, state_root=tmp_path).exists()
    assert not prepare_worker_handoff_path(
        batch_id=BATCH, worker_id=WORKER, state_root=tmp_path,
    ).exists()
