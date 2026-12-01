import json
import logging
import os
import subprocess
from pathlib import Path

import pytest
import yaml

from tests.support.handoff_test_support import (
    BATCH,
    aggregate_fixture,
    check_fixture_handoffs,
    prepare_aggregate_handoff_path,
    prepare_worker_handoff_path,
    run_fixture_worker,
    worker_aggregate_handoff_path,
    simulate_handoff_download,
    write_prepared_batch,
    write_prepared_handoffs,
)
from workflow_pipeline.prepare.batch_writer import PreparedBatchWriter
from workflow_pipeline.prepare.prepare_to_aggregate_manifest import load_prepare_aggregate_manifest
from workflow_pipeline.worker.runtime import runner as worker_runner
from workflow_pipeline.worker.worker_to_aggregate_manifest import (
    WorkerAggregateManifest,
    write_worker_aggregate_manifest,
)


def test_prepare_aggregate_uploads_one_complete_document(tmp_path):
    source_root = tmp_path / "prepared"
    workers = ["worker-01", "worker-02", "worker-03"]
    write_prepared_batch(source_root, config_name="block", worker_ids=workers)
    target = prepare_aggregate_handoff_path(state_root=tmp_path / "aggregate")
    upload = prepare_aggregate_handoff_path(state_root=source_root)
    member = simulate_handoff_download(upload, target.parent)
    assert member == target
    assert member.name == f"prepare-to-aggregate.json"
    document = json.loads(member.read_text())
    assert document["worker_ids"] == workers
    assert document["source_records"][0]["original_text"] == "||ads.example.com^"
    assert "source_item_index" not in document
    load_prepare_aggregate_manifest(member)

    document["source_records"][0].pop("original_text")
    member.write_text(json.dumps(document))
    with pytest.raises(ValueError):
        load_prepare_aggregate_manifest(member)


@pytest.mark.parametrize("worker_id", ["aggregate", "Aggregate", "worker-01-to-aggregate"])
def test_prepare_assignment_rejects_worker_ids_that_overlap_other_handoffs(tmp_path, worker_id):
    with pytest.raises(ValueError):
        prepare_worker_handoff_path(
            state_root=tmp_path, worker_id=worker_id
        )


def test_workflow_uploads_diagnostics_after_worker_failure_report(project_root, tmp_path):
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
        if "WORKER_ID" in step.get("env", {}) and "api.ipify.org" in step.get("run", "")
    ]
    assert not extra
    assert network["id"] == "log_worker_network_addresses"
    assert network["continue-on-error"] is True
    assert "${{ !cancelled()" in network["if"]
    assert "steps.process.outcome == 'failure'" in network["if"]
    assert worker_steps.index(network) < worker_steps.index(stage) < worker_steps.index(uploads[0])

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
            "BATCH_ID": BATCH,
            "WORKER_LOG_PATH": str(worker_log),
        },
        capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stderr
    address_log = (
        "=== Runner public network addresses ===\n"
        f"worker runner public address worker_id=worker-01 batch_id={BATCH} ipv4=192.0.2.1\n"
        f"worker runner public address worker_id=worker-01 batch_id={BATCH} ipv6=unavailable\n"
    )
    assert worker_log.read_text(encoding="utf-8") == "worker output\n" + address_log
    assert result.stdout == address_log
    assert not (tmp_path / ".tmp").exists()


def test_worker_records_only_its_terminal_json(tmp_path):
    workers = ["worker-01", "worker-02", "worker-03"]
    write_prepared_batch(tmp_path, config_name="block", worker_ids=workers)
    worker_id = workers[-1]
    worker_root = tmp_path / worker_id
    assignment = prepare_worker_handoff_path(state_root=tmp_path, worker_id=worker_id)
    simulate_handoff_download(assignment, worker_root / "handoffs")
    outcome = run_fixture_worker(
        worker_id=worker_id,
        state_root=worker_root,
    )
    assert outcome["overall_conclusion"] == "success"
    upload = worker_root / outcome["handoff_path"]
    assert upload.name == f"worker-03-to-aggregate.json"
    document = json.loads(upload.read_text())
    assert document["conclusion"] == "success"
    assert document["registrable_domain_results"] == []
    assert document["input_domain_results"] == []


def test_worker_with_invalid_assignment_clears_prior_result(tmp_path):
    worker_id = "worker-01"
    assignment = prepare_worker_handoff_path(
        worker_id=worker_id, state_root=tmp_path
    )
    stale_result = write_worker_aggregate_manifest(
        WorkerAggregateManifest(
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


def test_prepare_worker_fans_out_to_isolated_numbered_jsons(tmp_path):
    workers = ["worker-01", "worker-03", "worker-11"]
    write_prepared_batch(tmp_path, config_name="block", worker_ids=workers)
    assignments = {f"prepare-to-{worker}.json": worker for worker in workers}
    batch_dir = prepare_aggregate_handoff_path(state_root=tmp_path).parent
    assert {path.name for path in batch_dir.glob("prepare-to-worker-*.json")} == set(assignments)
    for name, worker in assignments.items():
        assert json.loads((batch_dir / name).read_text())["worker_id"] == worker


def test_production_code_has_four_package_owners(project_root):
    package = project_root / "src/workflow_pipeline"
    entries = {path.relative_to(package).parts[0] for path in package.rglob("*.py")}
    assert entries == {"__init__.py", "aggregate", "pipeline_run", "prepare", "worker"}


def test_retry_does_not_publish_stale_batch_when_worker_write_fails(
    tmp_path, monkeypatch
):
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


def test_three_worker_batches_reach_aggregate_with_validated_results(
    tmp_path, monkeypatch
):
    from workflow_pipeline.worker.delegation.lookup import (
        DelegationDnsEvidence,
        DelegationResult,
    )
    from workflow_pipeline.worker.runtime import lookup_services

    async def lookup_delegation(_checker, domain, **_kwargs):
        return DelegationResult(
            domain=domain,
            dns=DelegationDnsEvidence(ns_records_exist=True),
            nameservers=["ns.example.com"],
        )

    monkeypatch.setattr(lookup_services, "lookup_delegation_async", lookup_delegation)
    workers = ["worker-01", "worker-02", "worker-03"]
    prepared = tmp_path / "prepared"
    aggregate_root = tmp_path / "aggregate"
    write_prepared_batch(prepared, config_name="block", worker_ids=workers)
    prepare_upload = prepare_aggregate_handoff_path(state_root=prepared)
    prepare_target = prepare_aggregate_handoff_path(state_root=aggregate_root)
    simulate_handoff_download(prepare_upload, prepare_target.parent)
    with pytest.raises(ValueError, match="handoff file set mismatch") as error:
        check_fixture_handoffs(aggregate_root)[0]
    missing = [worker_aggregate_handoff_path(
        worker_id=worker_id, state_root=aggregate_root,
    ).name for worker_id in workers]
    assert str(error.value) == f"handoff file set mismatch: missing={missing!r} unexpected=[]"

    for worker_id in workers:
        work_root = tmp_path / worker_id
        assignment = prepare_worker_handoff_path(
            state_root=prepared, worker_id=worker_id,
        )
        target = prepare_worker_handoff_path(
            state_root=work_root, worker_id=worker_id,
        )
        simulate_handoff_download(assignment, target.parent)
        result = run_fixture_worker(
            worker_id=worker_id,
            state_root=work_root,
        )
        assert result["overall_conclusion"] == "success", result
        result_upload = work_root / result["handoff_path"]
        simulate_handoff_download(result_upload, prepare_target.parent)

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


@pytest.mark.parametrize("fails", [False, True])
def test_direct_worker_protects_http_debug_logs_and_restores_logging(
    tmp_path, caplog, monkeypatch, fails,
):
    workers = ["worker-01", "worker-02"]
    write_prepared_batch(tmp_path, config_name="block", worker_ids=workers)
    worker_id = workers[-1]
    worker_root = tmp_path / worker_id
    assignment = prepare_worker_handoff_path(state_root=tmp_path, worker_id=worker_id)
    simulate_handoff_download(assignment, worker_root / "handoffs")
    pool_logger = logging.getLogger("urllib3.connectionpool")
    caplog.set_level(logging.DEBUG, logger=pool_logger.name)

    invocation_directory = Path.cwd()

    def process(*args, **kwargs):
        assert Path.cwd() == invocation_directory
        pool_logger.debug("HTTP request path with a synthetic token marker")
        pool_logger.info("HTTP progress without a token")
        if fails:
            raise RuntimeError("fixture runtime failure")
        return worker_runner.WorkerDomainResultsEnvelope(
            registrable_domain_results=[], input_domain_results=[],
        )

    monkeypatch.setattr(worker_runner, "run_prepared_pipeline", process)
    outcome = run_fixture_worker(
        worker_id=worker_id, state_root=worker_root,
    )

    assert outcome["overall_conclusion"] == ("failure" if fails else "success")
    terminal = json.loads((worker_root / outcome["handoff_path"]).read_text(encoding="utf-8"))
    assert terminal["conclusion"] == outcome["overall_conclusion"]
    if fails:
        assert terminal["failure_reason"] == "fixture runtime failure"
    assert pool_logger.level == logging.DEBUG
    assert "HTTP progress without a token" in caplog.text
    assert "synthetic token marker" not in caplog.text
    assert not list(tmp_path.rglob("*.log"))
