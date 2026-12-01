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

def test_prepare_imports_aggregate_output_policy(project_root: Path) -> None:
    # A fresh interpreter exercises the Prepare-first import order.
    result = subprocess.run(
        [
            sys.executable,
            "-EB",
            "-c",
            "from workflow_pipeline.prepare import prepare_to_aggregate_manifest\n"
            "from workflow_pipeline.aggregate import config\n"
            "assert config.validate_unique_output_paths.__module__ == config.__name__\n"
            "assert prepare_to_aggregate_manifest.validate_unique_output_paths "
            "is config.validate_unique_output_paths\n",
        ],
        cwd=project_root / "src",
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize(
    ("cache_hit", "matched_key", "restored", "collision"),
    [
        ("true", "domain-pipeline-runtime-cache-block-123-2", True, None),
        ("false", "domain-pipeline-runtime-cache-block-123-1", True, None),
        ("", "", False, None),
        ("true", "domain-pipeline-runtime-cache-block-123-2", True, "worker-cache.sqlite3"),
        ("", "", False, "worker-cache.sqlite3-wal"),
        ("true", "domain-pipeline-runtime-cache-block-123-2", True, "restored-symlink"),
    ],
    ids=["exact", "fallback", "miss", "runtime-exists", "runtime-journal", "restored-symlink"],
)
def test_prepare_worker_cache_moves_restore_and_logs_the_result(
    project_root: Path, tmp_path: Path, cache_hit: str, matched_key: str,
    restored: bool, collision: str | None,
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
        ("CACHE_PRIMARY_KEY", "cache-primary-key"),
        ("CACHE_MATCHED_KEY", "cache-matched-key"),
    ):
        assert prepare["env"][name] == "${{ steps." + restore_id + ".outputs." + output + " }}"

    source = tmp_path / "worker-cache-merged.sqlite3"
    destination = tmp_path / "worker-cache.sqlite3"
    database = source
    if collision == "restored-symlink":
        database = tmp_path / "separate.sqlite3"
        source.symlink_to(database)
    original = None
    if restored:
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
            "CACHE_PRIMARY_KEY": "resolved-primary-key",
            "CACHE_MATCHED_KEY": matched_key,
        },
        capture_output=True, text=True, check=False,
    )
    if collision:
        assert result.returncode != 0
        assert "worker-cache" in result.stderr
        if collision == "restored-symlink":
            assert source.is_symlink()
            assert not destination.exists()
        else:
            assert occupant.read_bytes() == b"existing cache entry"
        if restored:
            assert database.read_bytes() == original
    else:
        assert result.returncode == 0, result.stderr
        assert not source.exists()
        assert destination.exists() is restored
        if restored:
            assert destination.read_bytes() == original
            with closing(sqlite3.connect(destination)) as connection:
                assert connection.execute("SELECT name FROM fixture").fetchall() == [("restored",)]
        lines = log.read_text(encoding="utf-8").splitlines()
        assert "worker cache restore config=block.preview run_id=123 run_attempt=2" in lines
        assert "worker cache primary_key=resolved-primary-key" in lines
        assert f"worker cache cache-hit={cache_hit}" in lines
        assert f"worker cache cache-matched-key={matched_key or '(none)'}" in lines
        expected = str(restored).lower()
        assert f"worker cache runtime_path=worker-cache.sqlite3 restored={expected}" in lines
