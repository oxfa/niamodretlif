import json

import pytest
import yaml

from tests.support.handoff_test_support import BATCH, write_prepared_batch
from workflow_pipeline.pipeline_run.handoffs import (
    HandoffRequest,
    restore_handoff,
    stage_handoff,
    stage_worker_inputs,
)
from workflow_pipeline.prepare.batch_writer import PreparedBatchWriter
from workflow_pipeline.prepare.prepare_to_aggregate_manifest import (
    prepare_aggregate_handoff_path,
)
from workflow_pipeline.prepare.prepare_to_worker_manifest import (
    prepare_worker_handoff_path,
)
from workflow_pipeline.worker.runtime.runner import run_worker


def test_prepare_aggregate_stages_one_complete_document(tmp_path):
    source_root = tmp_path / "prepared"
    workers = ["worker-01", "worker-02", "worker-03"]
    write_prepared_batch(source_root, config_name="block", worker_ids=workers)
    archive = tmp_path / "archive"
    request = HandoffRequest("prepare-aggregate", BATCH, config_name="block")
    stage_handoff(state_root=source_root, destination=archive, request=request)

    files = [path for path in archive.rglob("*") if path.is_file()]
    assert [path.name for path in files] == ["prepare-to-aggregate-handoff.json"]
    document = json.loads(files[0].read_text())
    assert document["worker_ids"] == workers
    assert document["source_records"][0]["original_text"] == "||ads.example.com^"
    assert "source_item_index" not in document
    restore_handoff(state_root=tmp_path / "aggregate", source=archive, request=request)

    document["source_records"][0].pop("original_text")
    files[0].write_text(json.dumps(document))
    with pytest.raises(ValueError):
        restore_handoff(
            state_root=tmp_path / "invalid", source=archive, request=request
        )


def test_prepare_aggregate_missing_document_cannot_be_staged(tmp_path):
    with pytest.raises(FileNotFoundError):
        stage_handoff(
            state_root=tmp_path / "missing",
            destination=tmp_path / "archive",
            request=HandoffRequest("prepare-aggregate", BATCH),
        )


def test_workflow_uploads_diagnostics_after_worker_failure_gate(project_root):
    workflow = yaml.safe_load(
        (project_root / ".github/workflows/_pipeline-run-batch.yml").read_text()
    )
    worker_steps = workflow["jobs"]["run_workers"]["steps"]
    gate = next(
        index
        for index, step in enumerate(worker_steps)
        if step.get("id") == "fail_worker"
    )
    upload = next(
        (
            step
            for step in worker_steps[gate + 1 :]
            if step.get("name") == "Upload Worker diagnostics"
        ),
        None,
    )
    assert upload is not None
    assert upload["if"] == "${{ !cancelled() }}"
    assert upload["continue-on-error"] is True
    assert upload["with"]["if-no-files-found"] == "ignore"
    assert upload["uses"].startswith("actions/upload-artifact@")
    for step_id in ("log_worker_network_addresses", "append_worker_network_addresses"):
        index, step = next(
            (index, step)
            for index, step in enumerate(worker_steps)
            if step.get("id") == step_id
        )
        assert index > gate
        assert step["continue-on-error"] is True


@pytest.mark.parametrize("assigned", [True, False])
def test_worker_records_only_its_terminal_json(tmp_path, assigned):
    workers = ["worker-01", "worker-02", "worker-03"]
    if assigned:
        write_prepared_batch(tmp_path, config_name="block", worker_ids=workers)
    worker_id = workers[-1]
    outcome = run_worker(
        batch_id=BATCH,
        worker_id=worker_id,
        source_root=tmp_path,
        state_root=tmp_path,
    )
    expected_conclusion = "success" if assigned else "failure"
    assert outcome["overall_conclusion"] == expected_conclusion
    stage_handoff(
        state_root=tmp_path,
        destination=tmp_path / "archive",
        request=HandoffRequest("worker-aggregate", BATCH, worker_id=worker_id),
    )
    files = [path for path in (tmp_path / "archive").rglob("*") if path.is_file()]
    assert [path.name for path in files] == ["worker-03-to-aggregate-handoff.json"]
    document = json.loads(files[0].read_text())
    assert document["conclusion"] == expected_conclusion
    if assigned:
        assert document["registrable_domain_results"] == []
        assert document["input_domain_results"] == []
    else:
        assert document["failure_reason"]


def test_prepare_worker_fans_out_to_isolated_numbered_jsons(tmp_path):
    workers = ["worker-01", "worker-03", "worker-11"]
    write_prepared_batch(tmp_path, config_name="block", worker_ids=workers)
    archive = tmp_path / "archive"
    stage_worker_inputs(
        state_root=tmp_path,
        batch_id=BATCH,
        worker_ids_json=json.dumps(workers),
        destination=archive,
    )
    for worker in workers:
        files = [path for path in (archive / worker).rglob("*") if path.is_file()]
        assert [path.name for path in files] == [f"prepare-to-{worker}-handoff.json"]
        assert json.loads(files[0].read_text())["worker_id"] == worker


def test_production_code_has_four_package_owners(project_root):
    package = project_root / "src/workflow_pipeline"
    entries = {path.relative_to(package).parts[0] for path in package.rglob("*.py")}
    assert entries == {"__init__.py", "aggregate", "pipeline_run", "prepare", "worker"}


def test_retry_does_not_publish_stale_batch_when_worker_write_fails(
    tmp_path, monkeypatch
):
    from workflow_pipeline.pipeline_run import handoff_io

    workers = ["worker-01", "worker-02", "worker-03"]
    prepared = write_prepared_batch(tmp_path, config_name="block", worker_ids=workers)
    real_replace = handoff_io.os.replace
    broken = prepare_worker_handoff_path(
        batch_id=BATCH,
        worker_id="worker-02",
        state_root=tmp_path,
    )

    def interrupt(source, destination):
        if destination == broken:
            raise OSError("interrupted replacement")
        real_replace(source, destination)

    monkeypatch.setattr(handoff_io.os, "replace", interrupt)
    with pytest.raises(OSError, match="interrupted replacement"):
        PreparedBatchWriter().write(prepared, state_root=tmp_path)
    assert not prepare_aggregate_handoff_path(
        batch_id=BATCH, state_root=tmp_path
    ).exists()
    for worker in workers[1:]:
        path = prepare_worker_handoff_path(
            batch_id=BATCH, worker_id=worker, state_root=tmp_path
        )
        assert not path.exists()


def test_each_worker_result_upload_has_a_unique_attempt_name(project_root):
    workflow = yaml.safe_load(
        (project_root / ".github/workflows/_pipeline-run-batch.yml").read_text()
    )
    steps = workflow["jobs"]["run_workers"]["steps"]
    upload = next(
        i for i, step in enumerate(steps) if step.get("id") == "upload_worker_bundle"
    )
    assert steps[upload]["with"]["name"].endswith("-attempt-${{ github.run_attempt }}")
    assert steps[upload + 1]["id"] == "record_worker_artifact_receipt"


def test_three_worker_batches_reach_aggregate_with_validated_results(
    tmp_path, monkeypatch
):
    from workflow_pipeline.aggregate.readiness import validate_aggregate_readiness
    from workflow_pipeline.aggregate.runner import aggregate_batch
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
    stage = tmp_path / "stage"
    write_prepared_batch(prepared, config_name="block", worker_ids=workers)
    stage_worker_inputs(
        state_root=prepared,
        batch_id=BATCH,
        worker_ids_json=json.dumps(workers),
        destination=stage / "assignments",
    )
    prepare_request = HandoffRequest("prepare-aggregate", BATCH, config_name="block")
    stage_handoff(
        state_root=prepared, destination=stage / "prepare", request=prepare_request
    )
    restore_handoff(
        state_root=aggregate_root, source=stage / "prepare", request=prepare_request
    )
    readiness = validate_aggregate_readiness(BATCH, state_root=aggregate_root)
    assert readiness["state"] == "not_ready"
    assert readiness["missing_worker_ids"] == workers

    for worker_id in workers:
        work_root = tmp_path / worker_id
        restore_handoff(
            state_root=work_root,
            source=stage / "assignments" / worker_id,
            request=HandoffRequest(
                "prepare-worker", BATCH, worker_id=worker_id, config_name="block"
            ),
        )
        result = run_worker(
            batch_id=BATCH,
            worker_id=worker_id,
            source_root=work_root,
            state_root=work_root,
        )
        assert result["overall_conclusion"] == "success", result
        result_request = HandoffRequest("worker-aggregate", BATCH, worker_id=worker_id)
        stage_handoff(
            state_root=work_root, destination=stage / worker_id, request=result_request
        )
        restore_handoff(
            state_root=aggregate_root, source=stage / worker_id, request=result_request
        )

    outcome = aggregate_batch(batch_id=BATCH, state_root=aggregate_root)
    assert outcome["state"] == "aggregated"
    assert outcome["cache_merge_summary"]["merged_cache_count"] == len(workers)
    output = aggregate_root / ".publish_worktree" / "output" / "filtered" / "block.txt"
    assert output.read_text().splitlines() == [
        "ads.example.com",
        "bad.example.net",
        "co.uk",
    ]
