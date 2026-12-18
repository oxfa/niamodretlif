"""Check shared stage policy and cache restore reporting."""

from __future__ import annotations

import os
import sqlite3
import subprocess
import sys
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from textwrap import dedent

import pytest
import yaml


def test_stages_share_output_policy_without_reverse_imports(project_root: Path) -> None:
    # A fresh interpreter makes dependencies loaded by each entry point observable.
    """Verify stages share output policy without reverse imports."""
    script = dedent("""\
        import sys
        from workflow_pipeline.worker.runtime import runner
        assert 'workflow_pipeline.prepare' not in sys.modules
        assert 'workflow_pipeline.pipeline_run' not in sys.modules
        from workflow_pipeline.prepare import pipeline_config, prepare_to_aggregate_manifest
        assert 'workflow_pipeline.aggregate' not in sys.modules
        from workflow_pipeline.prepare import output_config
        assert pipeline_config.AggregateConfig is output_config.AggregateConfig
        assert prepare_to_aggregate_manifest.validate_unique_output_paths is output_config.validate_unique_output_paths
    """)
    result = subprocess.run(
        [
            sys.executable,
            "-EB",
            "-c",
            script,
        ],
        cwd=project_root / "src",
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


CACHE_KEY = "worker-cache-1796126400"


def test_hosted_prepare_reuses_the_runtime_public_suffix_cache(
    project_root: Path, tmp_path: Path,
) -> None:
    """Verify hosted prepare reuses the runtime public suffix cache."""
    workflow = project_root / ".github/workflows/_run-pipeline.yml"
    steps = yaml.safe_load(workflow.read_text(encoding="utf-8"))["jobs"]["prepare_run"]["steps"]
    prepare_index = next(
        index for index, step in enumerate(steps) if step.get("id") == "prepare_handoffs"
    )
    cache_steps = [
        step for step in steps[:prepare_index] if step.get("id") == "public_suffix_cache"
    ]
    assert len(cache_steps) == 1
    cache_step = cache_steps[0]
    assert cache_step["uses"] == "actions/cache/restore@v6"
    base = steps[prepare_index]["env"]["XDG_CACHE_HOME"]
    assert cache_step["with"]["path"] == f"{base}/workflow-pipeline/public_suffix_list.dat"
    assert cache_step["with"]["restore-keys"] == "public-suffix-list-cache-"
    assert cache_step["with"]["key"] == "${{ steps.public_suffix_cache_key.outputs.key }}"
    key_step = next(
        step
        for step in steps[:steps.index(cache_step)]
        if step.get("id") == "public_suffix_cache_key"
    )
    output = tmp_path / "step-output"
    date_stub = "date() { [[ \"$*\" == '+%s' ]] && printf '%s\\n' 1796126400; }\n"
    subprocess.run(
        ["bash", "-eo", "pipefail", "-c", date_stub + key_step["run"]],
        env={**os.environ, "GITHUB_OUTPUT": str(output)},
        check=True,
    )
    assert output.read_text(encoding="utf-8") == "key=public-suffix-list-cache-1796126400\n"


def test_hosted_prepare_saves_the_public_suffix_cache_after_refresh(
    project_root: Path,
) -> None:
    """Publish a refreshed PSL under a new cache key."""
    workflow = project_root / ".github/workflows/_run-pipeline.yml"
    steps = yaml.safe_load(workflow.read_text(encoding="utf-8"))["jobs"]["prepare_run"]["steps"]
    restore = next(step for step in steps if step.get("id") == "public_suffix_cache")
    prepare = next(step for step in steps if step.get("id") == "prepare_handoffs")
    saves = [step for step in steps if step.get("uses", "").startswith("actions/cache/save@")]
    assert len(saves) == 1
    save = saves[0]
    assert save["uses"] == "actions/cache/save@v6"
    assert steps.index(save) > steps.index(prepare)
    assert save is steps[-1]
    assert save["if"] == (
        "${{ steps.prepare_handoffs.outputs.public_suffix_cache_refreshed == 'true' "
        "&& steps.public_suffix_cache.outputs.cache-hit != 'true' }}"
    )
    assert save["continue-on-error"] is True
    assert save["with"] == {name: restore["with"][name] for name in ("path", "key")}


@pytest.mark.parametrize("job_id", ["prepare_run", "run_workers", "aggregate_and_publish"])
def test_hosted_jobs_enable_uv_caching(project_root: Path, job_id: str) -> None:
    """Enable uv caching and use setup-uv's default save policy."""
    workflow = project_root / ".github/workflows/_run-pipeline.yml"
    steps = yaml.safe_load(workflow.read_text(encoding="utf-8"))["jobs"][job_id]["steps"]
    setup_steps = [
        step for step in steps if step.get("uses", "").startswith("astral-sh/setup-uv@")
    ]
    assert len(setup_steps) == 1
    inputs = setup_steps[0]["with"]
    assert inputs["enable-cache"] is True
    assert "save-cache" not in inputs


def _prepare_worker_cache_step(project_root: Path) -> tuple[str, dict[str, str]]:
    workflow = project_root / ".github/workflows/_run-pipeline.yml"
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
    assert (
        prepare["env"]["CACHE_RESTORE_KEY"] == "${{ needs.prepare_run.outputs.worker_cache_key }}"
    )
    script = prepare["run"].replace("${{ github.run_id }}", "123")
    script = script.replace("${{ github.run_attempt }}", "2")
    return script, {
        "MERGED_WORKER_CACHE_PATH": config["env"]["MERGED_WORKER_CACHE_PATH"],
        "WORKER_CACHE_PATH": job["env"]["WORKER_CACHE_PATH"],
    }


@dataclass(frozen=True)
class _RestoredCache:
    source: Path
    database: Path
    original: bytes | None
    occupant: Path | None


def _restored_worker_cache(
    tmp_path: Path, matched_key: str, collision: str | None,
) -> _RestoredCache:
    source = tmp_path / "worker-cache-merged.sqlite3"
    database = source
    if collision == "restored-symlink":
        database = tmp_path / "separate.sqlite3"
        source.symlink_to(database)
    original = None
    if matched_key:
        with closing(sqlite3.connect(database)) as connection:
            connection.execute("CREATE TABLE fixture (name TEXT)")
            connection.execute("INSERT INTO fixture VALUES ('restored')")
            connection.commit()
        original = database.read_bytes()
    occupant = tmp_path / collision if collision and collision != "restored-symlink" else None
    if occupant is not None:
        occupant.write_bytes(b"existing cache entry")
    return _RestoredCache(source, database, original, occupant)


@dataclass(frozen=True)
class _CacheRestoreCase:
    requested_key: str
    matched_key: str
    collision: str | None = None
    error: str | None = None


@pytest.mark.parametrize(
    "case",
    [
        pytest.param(_CacheRestoreCase(CACHE_KEY, CACHE_KEY), id="exact"),
        pytest.param(_CacheRestoreCase("", ""), id="no-snapshot-selected"),
        pytest.param(
            _CacheRestoreCase(CACHE_KEY, "", error="Could not restore the selected"),
            id="selected-miss",
        ),
        pytest.param(_CacheRestoreCase(
            CACHE_KEY,
            "worker-cache-1796126399",
            None,
            "Could not restore the selected"), id="different-snapshot"),
        pytest.param(_CacheRestoreCase(
            CACHE_KEY,
            CACHE_KEY,
            "worker-cache.sqlite3",
            "entry already exists"), id="runtime-exists"),
        pytest.param(_CacheRestoreCase(
            "", "", "worker-cache.sqlite3-wal", "entry already exists"), id="runtime-journal"),
        pytest.param(_CacheRestoreCase(
            CACHE_KEY,
            CACHE_KEY,
            "restored-symlink",
            "must be a regular file"), id="restored-symlink"),
    ],
)
def test_prepare_worker_cache_moves_restore_and_logs_the_result(
    project_root: Path, tmp_path: Path, case: _CacheRestoreCase,
) -> None:
    """Verify prepare worker cache moves restore and logs the result."""
    script, paths = _prepare_worker_cache_step(project_root)
    restored = _restored_worker_cache(tmp_path, case.matched_key, case.collision)
    destination = tmp_path / "worker-cache.sqlite3"
    log = tmp_path / "worker-01-cache.log"
    cache_hit = "true" if case.matched_key else ""
    result = subprocess.run(
        ["bash", "-eo", "pipefail", "-c", script],
        cwd=tmp_path,
        env={
            **os.environ,
            **paths,
            "WORKER_CACHE_LOG_PATH": str(log),
            "CONFIG_NAME": "block.preview",
            "CACHE_HIT": cache_hit,
            "CACHE_RESTORE_KEY": case.requested_key,
            "CACHE_MATCHED_KEY": case.matched_key,
        },
        capture_output=True, text=True, check=False,
    )
    if case.error:
        assert result.returncode != 0
        assert case.error in result.stderr
        if case.collision == "restored-symlink":
            assert restored.source.is_symlink()
        elif restored.occupant is not None:
            assert restored.occupant.read_bytes() == b"existing cache entry"
        if case.collision != destination.name:
            assert not destination.exists()
        if restored.original is not None:
            assert restored.database.read_bytes() == restored.original
    else:
        assert result.returncode == 0, result.stderr
        assert not restored.source.exists()
        assert destination.exists() is bool(case.matched_key)
        if case.matched_key:
            assert destination.read_bytes() == restored.original
            with closing(sqlite3.connect(destination)) as connection:
                assert connection.execute("SELECT name FROM fixture").fetchall() == [("restored",)]
        lines = log.read_text(encoding="utf-8").splitlines()
        assert "worker cache restore config=block.preview run_id=123 run_attempt=2" in lines
        assert f"worker cache requested_key={case.requested_key or '(none)'}" in lines
        assert f"worker cache cache-hit={cache_hit}" in lines
        assert f"worker cache cache-matched-key={case.matched_key or '(none)'}" in lines
        expected = str(bool(case.matched_key)).lower()
        assert f"worker cache runtime_path=worker-cache.sqlite3 restored={expected}" in lines
