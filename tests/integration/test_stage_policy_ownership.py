"""Check shared stage policy and cache restore reporting."""

from __future__ import annotations

import os
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path

import pytest
import yaml


def test_stages_share_output_policy_without_reverse_imports(project_root: Path) -> None:
    # A fresh interpreter makes dependencies loaded by each entry point observable.
    result = subprocess.run(
        [
            sys.executable,
            "-EB",
            "-c",
            "import sys\n"
            "from workflow_pipeline.worker.runtime import runner\n"
            "assert 'workflow_pipeline.prepare' not in sys.modules\n"
            "assert 'workflow_pipeline.pipeline_run' not in sys.modules\n"
            "from workflow_pipeline.prepare import pipeline_config, prepare_to_aggregate_manifest\n"
            "assert 'workflow_pipeline.aggregate' not in sys.modules\n"
            "from workflow_pipeline.prepare import output_config\n"
            "assert pipeline_config.AggregateConfig is output_config.AggregateConfig\n"
            "assert prepare_to_aggregate_manifest.validate_unique_output_paths "
            "is output_config.validate_unique_output_paths\n",
        ],
        cwd=project_root / "src",
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


CACHE_KEY = "worker-cache-1796126400"


def test_hosted_prepare_reuses_the_runtime_public_suffix_cache(project_root: Path) -> None:
    workflow = project_root / ".github/workflows/_pipeline-run-batch.yml"
    steps = yaml.safe_load(workflow.read_text(encoding="utf-8"))["jobs"]["prepare_run"]["steps"]
    batch_index = next(index for index, step in enumerate(steps) if step.get("id") == "batch")
    cache_steps = [step for step in steps[:batch_index] if step.get("id") == "public_suffix_cache"]
    assert len(cache_steps) == 1
    cache_step = cache_steps[0]
    assert cache_step["uses"].startswith("actions/cache@")
    base = steps[batch_index]["env"]["XDG_CACHE_HOME"]
    assert cache_step["with"]["path"] == f"{base}/workflow-pipeline/public_suffix_list.dat"
    assert cache_step["with"]["key"].startswith(cache_step["with"]["restore-keys"])


@pytest.mark.parametrize(
    ("requested_key", "matched_key", "collision", "error"),
    [
        pytest.param(CACHE_KEY, CACHE_KEY, None, None, id="exact"),
        pytest.param("", "", None, None, id="no-snapshot-selected"),
        pytest.param(CACHE_KEY, "", None, "Could not restore the selected", id="selected-miss"),
        pytest.param(
            CACHE_KEY, "worker-cache-1796126399", None, "Could not restore the selected",
            id="different-snapshot",
        ),
        pytest.param(
            CACHE_KEY, CACHE_KEY, "worker-cache.sqlite3", "entry already exists",
            id="runtime-exists",
        ),
        pytest.param("", "", "worker-cache.sqlite3-wal", "entry already exists", id="runtime-journal"),
        pytest.param(
            CACHE_KEY, CACHE_KEY, "restored-symlink", "must be a regular file",
            id="restored-symlink",
        ),
    ],
)
def test_prepare_worker_cache_moves_restore_and_logs_the_result(
    project_root: Path, tmp_path: Path, requested_key: str, matched_key: str,
    collision: str | None, error: str | None,
) -> None:
    workflow = project_root / ".github/workflows/_pipeline-run-batch.yml"
    config = yaml.safe_load(workflow.read_text(encoding="utf-8"))
    job = config["jobs"]["run_workers"]
    steps = job["steps"]
    restore_id = "restore_worker_cache"
    restore = next(step for step in steps if step.get("id") == restore_id)
    prepare = next(step for step in steps if step.get("id") == "prepare_worker_cache")
    assert steps.index(prepare) == steps.index(restore) + 1
    for name, output in (
        ("CACHE_HIT", "cache-hit"),
        ("CACHE_MATCHED_KEY", "cache-matched-key"),
    ):
        assert prepare["env"][name] == "${{ steps." + restore_id + ".outputs." + output + " }}"
    assert prepare["env"]["CACHE_RESTORE_KEY"] == "${{ needs.prepare_run.outputs.worker_cache_key }}"

    source = tmp_path / "worker-cache-merged.sqlite3"
    destination = tmp_path / "worker-cache.sqlite3"
    database = source
    if collision == "restored-symlink":
        database = tmp_path / "separate.sqlite3"
        source.symlink_to(database)
    original = None
    if matched_key:
        with closing(sqlite3.connect(database)) as connection, connection:
            connection.execute("CREATE TABLE fixture (name TEXT)")
            connection.execute("INSERT INTO fixture VALUES ('restored')")
        original = database.read_bytes()
    if collision and collision != "restored-symlink":
        occupant = tmp_path / collision
        occupant.write_bytes(b"existing cache entry")

    script = prepare["run"]
    for expression, value in {
        "github.run_id": "123",
        "github.run_attempt": "2",
    }.items():
        script = script.replace("${{ " + expression + " }}", value)
    log = tmp_path / "worker-01-cache.log"
    cache_hit = "true" if matched_key else ""
    result = subprocess.run(
        ["bash", "-eo", "pipefail", "-c", script],
        cwd=tmp_path,
        env={
            **os.environ,
            "MERGED_WORKER_CACHE_PATH": config["env"]["MERGED_WORKER_CACHE_PATH"],
            "WORKER_CACHE_PATH": job["env"]["WORKER_CACHE_PATH"],
            "WORKER_CACHE_LOG_PATH": str(log),
            "CONFIG_NAME": "block.preview",
            "CACHE_HIT": cache_hit,
            "CACHE_RESTORE_KEY": requested_key,
            "CACHE_MATCHED_KEY": matched_key,
        },
        capture_output=True, text=True, check=False,
    )
    if error:
        assert result.returncode != 0
        assert error in result.stderr
        if collision == "restored-symlink":
            assert source.is_symlink()
        elif collision:
            assert occupant.read_bytes() == b"existing cache entry"
        if collision != destination.name:
            assert not destination.exists()
        if original is not None:
            assert database.read_bytes() == original
    else:
        assert result.returncode == 0, result.stderr
        assert not source.exists()
        assert destination.exists() is bool(matched_key)
        if matched_key:
            assert destination.read_bytes() == original
            with closing(sqlite3.connect(destination)) as connection:
                assert connection.execute("SELECT name FROM fixture").fetchall() == [("restored",)]
        lines = log.read_text(encoding="utf-8").splitlines()
        assert "worker cache restore config=block.preview run_id=123 run_attempt=2" in lines
        assert f"worker cache requested_key={requested_key or '(none)'}" in lines
        assert f"worker cache cache-hit={cache_hit}" in lines
        assert f"worker cache cache-matched-key={matched_key or '(none)'}" in lines
        expected = str(bool(matched_key)).lower()
        assert f"worker cache runtime_path=worker-cache.sqlite3 restored={expected}" in lines
