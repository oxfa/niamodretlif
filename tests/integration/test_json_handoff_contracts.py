"""Validate the JSON handoff formats shared by pipeline stages."""

import json
import logging
import os
import re
import subprocess
from pathlib import Path
from urllib.parse import urlparse

import pytest
import yaml

from tests.support.handoff_test_support import (
    aggregate_fixture,
    check_fixture_handoffs,
    prepare_aggregate_handoff_path,
    prepare_worker_handoff_path,
    run_fixture_worker,
    simulate_handoff_download,
    worker_aggregate_handoff_path,
    write_prepare_worker_fixture,
    write_prepared_batch,
    write_prepared_handoffs,
)
from tests.support.public_suffix_test_support import fixture_public_suffix_snapshot
from tests.support.runtime_stage_support import lookup_actionable_delegation
from workflow_pipeline.pipeline_run.commands import main
from workflow_pipeline.prepare.batch_writer import PreparedBatchWriter
from workflow_pipeline.prepare.prepare_to_aggregate_manifest import load_prepare_aggregate_manifest
from workflow_pipeline.worker.runtime import lookup_services
from workflow_pipeline.worker.runtime import runner as worker_runner
from workflow_pipeline.worker.worker_to_aggregate_manifest import (
    WorkerAggregateManifest,
    write_worker_aggregate_manifest,
)


def test_restored_prepare_handoff_requires_original_source_text(tmp_path):
    """Verify restored prepare handoff requires original source text."""
    source_root = tmp_path / "prepared"
    workers = ["worker-01", "worker-02", "worker-03"]
    write_prepared_batch(source_root, config_name="block", worker_ids=workers)
    target = prepare_aggregate_handoff_path(state_root=tmp_path / "aggregate")
    upload = prepare_aggregate_handoff_path(state_root=source_root)
    member = simulate_handoff_download(upload, target.parent)
    restored = load_prepare_aggregate_manifest(target)
    assert restored.worker_ids == workers
    assert restored.source_records[0]["original_text"] == "||ads.example.com^"
    document = json.loads(member.read_text())

    document["source_records"][0].pop("original_text")
    member.write_text(json.dumps(document))
    with pytest.raises(ValueError, match="source-item record has unsupported or missing fields"):
        load_prepare_aggregate_manifest(member)


@pytest.mark.parametrize("worker_id", ["aggregate", "Aggregate", "worker-01-to-aggregate"])
def test_prepare_assignment_rejects_worker_ids_that_overlap_other_handoffs(tmp_path, worker_id):
    """Verify prepare assignment rejects worker ids that overlap other handoffs."""
    with pytest.raises(ValueError):
        prepare_worker_handoff_path(
            state_root=tmp_path, worker_id=worker_id
        )


def _step_run_references_host(step, expected_host):
    run_script = step.get("run", "")
    for candidate in re.findall(r"https?://[^\s'\"<>]+", run_script):
        if urlparse(candidate).hostname == expected_host:
            return True
    return False


def _worker_network_step(project_root):
    workflow = yaml.safe_load(
        (project_root / ".github/workflows/_pipeline-run-batch.yml").read_text()
    )
    worker_job = workflow["jobs"]["run_workers"]
    worker_steps = worker_job["steps"]
    report = next(
        index
        for index, step in enumerate(worker_steps)
        if step.get("id") == "report_worker_failure"
    )
    uploads = [
        step for step in worker_steps[report + 1 :]
        if step.get("uses") == "actions/upload-artifact@v7"
    ]
    diagnostic_paths = ["${{ env.WORKER_LOG_PATH }}", "${{ env.WORKER_CACHE_LOG_PATH }}"]
    assert [step["with"]["path"] for step in uploads] == [
        "${{ needs.prepare_run.outputs.batch_id }}-" + path for path in diagnostic_paths
    ]
    stage = next(
        step for step in worker_steps if step.get("name") == "Stage Worker diagnostics for upload"
    )
    assert stage["env"]["DIAGNOSTIC_PATHS"].splitlines() == diagnostic_paths
    assert stage["continue-on-error"] is True
    for step in uploads:
        assert step["if"] == "${{ !cancelled() }}"
        assert step["continue-on-error"] is True
        assert step["with"]["if-no-files-found"] == "ignore"
    assert worker_job["env"]["WORKER_LOG_PATH"] == "${{ matrix.worker_id }}.log"
    assert worker_job["env"]["WORKER_CACHE_LOG_PATH"] == "${{ matrix.worker_id }}-cache.log"
    network, *extra = [
        step for step in worker_steps[report + 1 :]
        if "WORKER_ID" in step.get("env", {}) and _step_run_references_host(step, "api.ipify.org")
    ]
    assert not extra
    assert network["id"] == "log_worker_network_addresses"
    assert network["continue-on-error"] is True
    assert "${{ !cancelled()" in network["if"]
    assert "steps.process.outcome == 'failure'" in network["if"]
    assert worker_steps.index(network) < worker_steps.index(stage) < worker_steps.index(uploads[0])

    return network


def test_workflow_uploads_diagnostics_after_worker_failure_report(project_root, tmp_path):
    """Verify workflow uploads diagnostics after worker failure report."""
    network = _worker_network_step(project_root)
    batch_id = "batch-direct-123-attempt-1"
    curl = tmp_path / "curl"
    curl.write_text(
        '#!/bin/bash\n'
        'case "$1" in\n'
        '  -4) printf "192.0.2.1\\n" ;;\n'
        '  -6) exit 28 ;;\n'
        '  *) exit 90 ;;\n'
        'esac\n',
        encoding="utf-8",
    )
    curl.chmod(0o700)
    worker_log = tmp_path / "worker-01.log"
    worker_log.write_text("worker output\n", encoding="utf-8")
    result = subprocess.run(
        ["bash", "-eo", "pipefail", "-c", network["run"]],
        cwd=tmp_path,
        env={
            **os.environ,
            "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}",
            "WORKER_ID": "worker-01",
            "BATCH_ID": batch_id,
            "WORKER_LOG_PATH": str(worker_log),
        },
        capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stderr
    address_log = (
        "=== Runner public network addresses ===\n"
        f"worker runner public address worker_id=worker-01 batch_id={batch_id} ipv4=192.0.2.1\n"
        f"worker runner public address worker_id=worker-01 batch_id={batch_id} ipv6=unavailable\n"
    )
    assert worker_log.read_text(encoding="utf-8") == "worker output\n" + address_log
    assert result.stdout == address_log


def test_worker_with_invalid_assignment_clears_prior_result(tmp_path):
    """Verify worker with invalid assignment clears prior result."""
    worker_id = "worker-01"
    assignment = prepare_worker_handoff_path(
        worker_id=worker_id, state_root=tmp_path
    )
    stale_result = write_worker_aggregate_manifest(
        WorkerAggregateManifest(
            public_suffix_snapshot_sha256=fixture_public_suffix_snapshot()["sha256"],
            worker_id=worker_id, conclusion="failure", failure_reason="old result",
        ),
        worker_aggregate_handoff_path(state_root=tmp_path, worker_id=worker_id),
    )
    assignment.write_text("{}", encoding="utf-8")

    outcome = run_fixture_worker(
        worker_id=worker_id, state_root=tmp_path,
    )
    assert outcome["overall_conclusion"] == "failure"
    assert "invalid prepare worker configuration" in outcome["error_reason"]
    assert outcome["handoff_path"] is None
    assert not stale_result.exists()


def test_production_code_has_four_package_owners(project_root):
    """Verify production code has four package owners."""
    package = project_root / "src/workflow_pipeline"
    entries = {path.relative_to(package).parts[0] for path in package.rglob("*.py")}
    assert entries == {"__init__.py", "aggregate", "pipeline_run", "prepare", "worker"}


def test_worker_reports_cache_snapshot_allocation_failure(tmp_path, monkeypatch, capsys):
    """Keep the terminal failure result when cache snapshot allocation fails."""
    worker_id = "worker-01"
    write_prepare_worker_fixture(tmp_path, worker_id=worker_id)
    assignment = prepare_worker_handoff_path(state_root=tmp_path, worker_id=worker_id)
    handoff = worker_aggregate_handoff_path(state_root=tmp_path, worker_id=worker_id)
    cache = tmp_path / "cache.sqlite"

    def fail_snapshot(path: Path) -> None:
        assert path == cache and path.is_file()
        raise MemoryError("cache snapshot allocation failed")

    monkeypatch.setattr(worker_runner, "snapshot_worker_cache", fail_snapshot)
    assert main([
        "worker",
        "--prepare-to-worker-handoff", str(assignment),
        "--worker-to-aggregate-handoff", str(handoff),
        "--worker-cache", str(cache),
    ]) == 1

    reply = json.loads(capsys.readouterr().out)
    terminal = json.loads(handoff.read_text(encoding="utf-8"))
    assert reply["overall_conclusion"] == terminal["conclusion"] == "failure"
    assert reply["handoff_path"] == str(handoff)
    assert reply["error_reason"] == terminal["failure_reason"] == "cache snapshot allocation failed"
    assert terminal["worker_id"] == worker_id
    assert terminal["public_suffix_snapshot_sha256"] == fixture_public_suffix_snapshot()["sha256"]


def test_retry_does_not_publish_stale_batch_when_worker_write_fails(
    tmp_path, monkeypatch
):
    """Verify retry does not publish stale batch when worker write fails."""
    workers = ["worker-01", "worker-02", "worker-03"]
    prepared = write_prepared_batch(tmp_path, config_name="block", worker_ids=workers)
    real_replace = os.replace
    broken = prepare_worker_handoff_path(
        worker_id="worker-02",
        state_root=tmp_path,
    )

    def interrupt(source, destination):
        if destination == broken:
            raise OSError("interrupted replacement")
        real_replace(source, destination)

    monkeypatch.setattr(os, "replace", interrupt)
    with pytest.raises(OSError, match="interrupted replacement"):
        write_prepared_handoffs(PreparedBatchWriter(), prepared, state_root=tmp_path)
    assert not prepare_aggregate_handoff_path(
        state_root=tmp_path
    ).exists()
    for worker in workers[1:]:
        path = prepare_worker_handoff_path(
            worker_id=worker, state_root=tmp_path
        )
        assert not path.exists()


def _deliver_worker_result(tmp_path, prepared, download_dir, worker_id, monkeypatch):
    work_root = tmp_path / worker_id
    assignment = prepare_worker_handoff_path(
        state_root=prepared, worker_id=worker_id,
    )
    target = prepare_worker_handoff_path(
        state_root=work_root, worker_id=worker_id,
    )
    simulate_handoff_download(assignment, target.parent)
    with monkeypatch.context() as worker_environment:
        worker_environment.chdir(work_root)
        result = run_fixture_worker(worker_id=worker_id, state_root=work_root)
    assert result["overall_conclusion"] == "success", result
    assert not (work_root / "output").exists()
    result_upload = work_root / result["handoff_path"]
    simulate_handoff_download(result_upload, download_dir)


def test_batch_with_three_workers_reaches_aggregate_with_validated_results(
    tmp_path, monkeypatch
):
    """Verify batch with three workers reaches aggregate with validated results."""
    monkeypatch.setattr(
        lookup_services, "lookup_delegation_async", lookup_actionable_delegation
    )
    workers = ["worker-01", "worker-02", "worker-03"]
    prepared = tmp_path / "prepared"
    aggregate_root = tmp_path / "aggregate"
    write_prepared_batch(prepared, config_name="block", worker_ids=workers)
    prepare_upload = prepare_aggregate_handoff_path(state_root=prepared)
    prepare_target = prepare_aggregate_handoff_path(state_root=aggregate_root)
    simulate_handoff_download(prepare_upload, prepare_target.parent)
    with pytest.raises(ValueError, match="handoff file set mismatch") as error:
        check_fixture_handoffs(aggregate_root)
    missing = [worker_aggregate_handoff_path(
        worker_id=worker_id, state_root=aggregate_root,
    ).name for worker_id in workers]
    assert str(error.value) == f"handoff file set mismatch: missing={missing!r} unexpected=[]"

    for worker_id in workers:
        _deliver_worker_result(tmp_path, prepared, prepare_target.parent, worker_id, monkeypatch)

    output_root = tmp_path / "rendered results"
    outcome = aggregate_fixture(
        state_root=aggregate_root, output_root=output_root,
    )
    assert outcome["state"] == "aggregated"
    assert outcome["cache_merge_summary"]["merged_cache_count"] == len(workers)
    output = output_root / outcome["final_output_paths"]["filtered"][0]
    assert output == output_root / "output/filtered/block.txt"
    assert (aggregate_root / outcome["final_state_paths"]["cache"]).is_file()
    assert not (aggregate_root / ".publish_worktree").exists()
    assert output.read_text().splitlines() == [
        "ads.example.com",
        "bad.example.net",
        "co.uk",
    ]


@pytest.mark.parametrize("failure_type", [None, RuntimeError, TypeError])
def test_direct_worker_protects_http_debug_logs_and_restores_logging(
    tmp_path, caplog, monkeypatch, failure_type,
):
    """Redact Worker failure handoffs and restore the HTTP logger after execution."""
    workers = ["worker-01", "worker-02"]
    write_prepared_batch(tmp_path, config_name="block", worker_ids=workers)
    worker_id = workers[-1]
    worker_root = tmp_path / worker_id
    assignment = prepare_worker_handoff_path(state_root=tmp_path, worker_id=worker_id)
    simulate_handoff_download(assignment, worker_root / "handoffs")
    pool_logger = logging.getLogger("urllib3.connectionpool")
    caplog.set_level(logging.DEBUG, logger=pool_logger.name)

    token = "synthetic token marker"
    monkeypatch.setenv("IP_LOCATION_IPINFO_TOKEN", token)
    invocation_directory = Path.cwd()

    async def process(*_args, **_kwargs):
        assert Path.cwd() == invocation_directory
        pool_logger.debug("HTTP request path with a synthetic token marker")
        pool_logger.info("HTTP progress without a token")
        if failure_type is not None:
            raise failure_type(f"fixture runtime failure: {token}")
        return worker_runner.WorkerDomainResultsEnvelope(
            registrable_domain_results=[], input_domain_results=[],
        )

    monkeypatch.setattr(worker_runner, "run_prepared_pipeline_async", process)
    outcome = run_fixture_worker(
        worker_id=worker_id, state_root=worker_root,
    )

    assert outcome["overall_conclusion"] == ("failure" if failure_type is not None else "success")
    terminal = json.loads((worker_root / outcome["handoff_path"]).read_text(encoding="utf-8"))
    assert terminal["conclusion"] == outcome["overall_conclusion"]
    if failure_type is not None:
        assert terminal["failure_reason"] == "fixture runtime failure: [REDACTED]"
        assert outcome["error_reason"] == terminal["failure_reason"]
    assert pool_logger.level == logging.DEBUG
    assert "HTTP progress without a token" in caplog.text
    assert token not in caplog.text
    assert not list(tmp_path.rglob("*.log"))
