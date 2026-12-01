"""Check workflow handoff restore identity through the actual CLI."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from tests.support.handoff_test_support import (
    prepare_aggregate_handoff_path,
    prepare_worker_handoff_path,
    worker_aggregate_handoff_path,
    write_prepare_aggregate_fixture,
    write_prepare_worker_fixture,
)
from workflow_pipeline.worker.worker_to_aggregate_manifest import (
    WorkerAggregateManifest,
    write_worker_aggregate_manifest,
)


def test_prepare_cli_uses_explicit_input_and_outputs(tmp_path: Path, project_root: Path) -> None:
    config = tmp_path / "nested/fixture.v2.yaml"
    config.parent.mkdir()
    (tmp_path / "source.txt").write_text("ads.example.com\n", encoding="utf-8")
    config.write_text(json.dumps({
        "sources": [{"id": "fixture", "input": {
            "type": "file", "location": "source.txt", "format": "plain",
        }}],
        "aggregate": {"output": {
            "filtered": [{"path": "filtered.txt"}],
            "review": "review.csv",
            "unactionable": "unactionable.txt",
        }},
    }), encoding="utf-8")
    completion = Path("custom/prepared.json")
    assignments = Path("worker inputs")
    result = subprocess.run(
        [
            sys.executable, str(project_root / "src/pipeline_run.py"), "prepare",
            "--config", str(config), "--worker-count", "2",
            "--prepare-to-aggregate-handoff", str(completion), "--prepare-to-worker-handoffs-dir", str(assignments),
        ],
        cwd=tmp_path, capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    workers = ["worker-01", "worker-02"]
    worker_paths = {
        worker_id: str(assignments / f"prepare-to-{worker_id}.json")
        for worker_id in workers
    }
    assert payload["config_name"] == "fixture.v2"
    assert payload["prepare_to_aggregate_handoff_path"] == str(completion)
    assert "handoff_path" not in payload and "worker_handoff_paths" not in payload
    assert payload["expected_workers"] == workers
    assert payload["prepare_to_worker_handoff_paths"] == worker_paths
    handoff = json.loads((tmp_path / completion).read_text())
    assert "batch_id" not in payload and "batch_id" not in handoff
    assert handoff["worker_ids"] == workers
    for worker_id, path in worker_paths.items():
        assignment = json.loads((tmp_path / path).read_text())
        assert assignment["worker_id"] == worker_id
        assert "batch_id" not in assignment
    assert not (tmp_path / ".workflow_state").exists()


@pytest.mark.parametrize(
    ("handoff", "case"),
    [
        (handoff, case)
        for handoff in ("aggregate", "worker")
        for case in ("present", "missing", "directory", "null", "symlink", "symlink-parent", "glob")
    ] + [("worker", case) for case in (
        "missing-id", "extra-id", "duplicate-path", "unknown-slot", "roster-mismatch", "wrong-count",
        "invalid-config-name", "missing-config-name", "nonconsecutive-slot",
    )],
)
def test_prepare_uploads_use_emitted_paths(
    tmp_path: Path, project_root: Path, handoff: str, case: str,
) -> None:
    write_prepare_aggregate_fixture(tmp_path)
    worker_id = "worker-01"
    write_prepare_worker_fixture(tmp_path, worker_id=worker_id)
    aggregate = prepare_aggregate_handoff_path(state_root=tmp_path)
    worker = prepare_worker_handoff_path(
        state_root=tmp_path, worker_id=worker_id,
    )
    canonical, other = (aggregate, worker) if handoff == "aggregate" else (worker, aggregate)
    emitted = tmp_path / "published" / canonical.name
    emitted.parent.mkdir()
    other_emitted = emitted.parent / other.name
    other_emitted.write_bytes(other.read_bytes())
    if case in {"present", "symlink-parent"}:
        emitted.write_bytes(canonical.read_bytes())
    elif case == "directory":
        emitted.mkdir()
    elif case == "symlink":
        emitted.symlink_to(canonical)
    if case == "symlink-parent":
        (tmp_path / "redirect").symlink_to(emitted.parent, target_is_directory=True)
        emitted = tmp_path / "redirect" / emitted.name
    if case == "glob":
        emitted = emitted.with_name("*.json")
    path = None if case == "null" else emitted.relative_to(tmp_path).as_posix()
    other_path = other_emitted.relative_to(tmp_path).as_posix()
    aggregate_path, worker_path = (path, other_path) if handoff == "aggregate" else (other_path, path)
    worker_paths = {worker_id: worker_path}
    expected_workers = [worker_id]
    if case == "missing-id":
        worker_paths.clear()
    elif case == "extra-id":
        emitted.write_bytes(canonical.read_bytes())
        extra_path = emitted.with_name("prepare-to-worker-02.json")
        extra_path.write_bytes(canonical.read_bytes())
        worker_paths["worker-02"] = extra_path.relative_to(tmp_path).as_posix()
    elif case == "duplicate-path":
        worker_paths[worker_id] = aggregate_path
    elif case == "unknown-slot":
        expected_workers = ["worker-21"]
        worker_paths = {"worker-21": worker_path}
        emitted.write_bytes(canonical.read_bytes())
    elif case == "roster-mismatch":
        expected_workers = ["worker-02"]
        emitted.write_bytes(canonical.read_bytes())
    elif case == "wrong-count":
        expected_workers = []
        worker_paths.clear()
        emitted.write_bytes(canonical.read_bytes())

    if case == "nonconsecutive-slot":
        expected_workers = ["worker-02"]
        worker_paths = {"worker-02": worker_path}
        emitted.write_bytes(canonical.read_bytes())
    report_config = {}
    if case != "missing-config-name":
        report_config["config_name"] = "../block" if case == "invalid-config-name" else "block.preview"

    workflow = project_root / ".github/workflows/_pipeline-run-batch.yml"
    steps = yaml.safe_load(workflow.read_text())["jobs"]["prepare_run"]["steps"]
    upload = next(s for s in steps if s.get("name") == "Upload prepared batch artifact")
    assert upload["uses"] == "actions/upload-artifact@v7"
    assert upload["with"]["path"] == "${{ steps.batch.outputs.prepare_to_aggregate_handoff_path }}"
    assert "include-hidden-files" not in upload["with"]
    assert upload["with"]["if-no-files-found"] == "error"
    assert upload["with"]["archive"] is True
    build = next(step for step in steps if step.get("id") == "batch")
    setup = next(step for step in steps if step.get("name") == "Create fresh handoff directory")
    assert steps.index(setup) < steps.index(build)
    stub = tmp_path / "src/pipeline_run.py"
    stub.parent.mkdir()
    stub.write_text(
        '#!/bin/bash\n'
        '[[ " $* " == *" --worker-count $WORKER_COUNT "* ]] || exit 64\n'
        '[[ " $* " == *" --prepare-to-worker-handoffs-dir handoffs "* ]] || exit 64\n'
        '[[ " $* " == *" --prepare-to-aggregate-handoff handoffs/prepare-to-aggregate.json "* ]] || exit 64\n'
        'printf "%s\\n" "$BATCH_RESULT"\n'
    )
    stub.chmod(0o700)
    script = build["run"].replace("${{ inputs.config_path }}", "fixture.yaml")
    output = tmp_path / "github-output"
    result = subprocess.run(
        ["bash", "-eo", "pipefail", "-c", script],
        cwd=tmp_path,
        env={
            **os.environ,
            "GITHUB_OUTPUT": str(output),
            "HANDOFFS_DIR": "handoffs",
            "WORKER_COUNT": "1",
            "BATCH_RESULT": json.dumps({
                **report_config,
                "prepare_to_aggregate_handoff_path": aggregate_path,
                "prepare_to_worker_handoff_paths": worker_paths,
                "expected_workers": expected_workers,
                "committed_paths": [aggregate.relative_to(tmp_path).as_posix(),
                                    worker.relative_to(tmp_path).as_posix()],
            }),
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert json.loads((tmp_path / "prepare.json").read_text())["prepare_to_worker_handoff_paths"] == worker_paths
    assert not (tmp_path / "batch.json").exists()
    assert "=== Build committed batch state ===" in (tmp_path / "prepare.log").read_text()
    if case == "present":
        assert result.returncode == 0, result.stderr
        outputs = dict(line.split("=", 1) for line in output.read_text().splitlines())
        assert outputs["config_name"] == "block.preview"
        assert outputs["prepare_to_aggregate_handoff_path"] == aggregate_path
        assert json.loads(outputs["prepare_to_worker_handoff_paths"]) == {worker_id: worker_path}
        assert json.loads(outputs["worker_ids_json"]) == expected_workers
    else:
        assert result.returncode != 0
        reason = (
            "Prepare handoff path must be a regular file"
            if case in {"missing", "directory", "symlink", "symlink-parent"}
            else "Prepare did not report"
        )
        assert reason in (tmp_path / "prepare.log").read_text()
        assert not output.exists()


@pytest.mark.parametrize("case", ["success", "failure", "missing", "null", "symlink", "symlink-parent", "outside", "glob"])
def test_worker_upload_uses_emitted_handoff_path(
    tmp_path: Path, project_root: Path, case: str,
) -> None:
    state_root = tmp_path / "runner"
    state_root.mkdir()
    batch_id, worker_id = "batch-123-attempt-1", "worker-03"
    canonical = write_worker_aggregate_manifest(
        WorkerAggregateManifest(
            worker_id=worker_id, conclusion="failure",
            failure_reason="stale result",
        ),
        worker_aggregate_handoff_path(state_root=state_root, worker_id=worker_id),
    )
    emitted = state_root / "published" / canonical.name
    emitted.parent.mkdir()
    if case in {"success", "failure", "symlink-parent"}:
        emitted.write_text('{"conclusion": "' + case + '"}', encoding="utf-8")
    elif case == "symlink":
        emitted.symlink_to(canonical)
    path = emitted.relative_to(state_root).as_posix()
    if case == "symlink-parent":
        (state_root / "redirect").symlink_to(emitted.parent, target_is_directory=True)
        path = f"redirect/{emitted.name}"
    elif case == "outside":
        path = "../outside.json"
        (tmp_path / "outside.json").write_text("{}", encoding="utf-8")
    elif case == "glob":
        path = "published/*.json"
        (state_root / path).write_text("{}", encoding="utf-8")
    payload = {
        "overall_conclusion": "success" if case == "success" else "failure",
        "handoff_path": None if case == "null" else path,
    }
    (state_root / "worker.json").write_text(json.dumps(payload), encoding="utf-8")

    workflow = project_root / ".github/workflows/_pipeline-run-batch.yml"
    steps = yaml.safe_load(workflow.read_text())["jobs"]["run_workers"]["steps"]
    upload_index = next(i for i, step in enumerate(steps) if step.get("id") == "upload_worker_result")
    check, upload, failure_report = steps[upload_index - 1:upload_index + 2]
    assert "steps.process.outcome == 'failure'" in check["if"]
    assert "steps.process.outcome == 'success'" in check["if"]
    assert "steps.handoff_upload_path.outcome == 'success'" in upload["if"]
    assert upload["uses"] == "actions/upload-artifact@v7"
    assert upload["with"]["path"] == "${{ steps.handoff_upload_path.outputs.path }}"
    assert "include-hidden-files" not in upload["with"]
    assert upload["with"]["if-no-files-found"] == "error"
    assert upload["with"]["archive"] is True
    assert failure_report["id"] == "report_worker_failure"
    assert failure_report["if"] == "${{ failure() && !cancelled() }}"

    script = check["run"]
    for expression, value in (
        ("${{ needs.prepare_run.outputs.batch_id }}", batch_id),
        ("${{ matrix.worker_id }}", worker_id),
    ):
        script = script.replace(expression, value)
    output = tmp_path / "workflow-output"
    result = subprocess.run(
        ["bash", "-eo", "pipefail", "-c", script],
        cwd=state_root,
        env={**os.environ, "GITHUB_OUTPUT": str(output)},
        capture_output=True,
        text=True,
        check=False,
    )
    if case in {"success", "failure"}:
        assert result.returncode == 0, result.stderr
        assert output.read_text() == f"path={path}\n"
    else:
        assert result.returncode != 0
        assert not output.exists()


def test_aggregate_cli_uses_explicit_handoff_and_publish_paths(
    tmp_path: Path, project_root: Path,
) -> None:
    write_prepare_aggregate_fixture(tmp_path)
    prepare_handoff = tmp_path / "prepared.json"
    prepare_aggregate_handoff_path(state_root=tmp_path).rename(prepare_handoff)
    worker_results = tmp_path / "incoming-results"
    worker_results.mkdir()
    output_root = tmp_path / "publish-dir"
    cache = tmp_path / "cache/store.sqlite3"
    result = subprocess.run(
        [
            sys.executable, str(project_root / "src/pipeline_run.py"), "aggregate",
            "--prepare-to-aggregate-handoff", str(prepare_handoff),
            "--worker-handoffs-dir", str(worker_results),
            "--publish-output-dir", str(output_root), "--merged-worker-cache-path", str(cache),
        ],
        cwd=tmp_path, capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["state"] == "aggregated"
    assert "final_debug_paths" not in payload
    assert payload["final_state_paths"] == {"cache": str(cache)}
    assert (output_root / "output/filtered/block.txt").is_file()
    assert sorted(path.name for path in tmp_path.iterdir()) == [
        "cache", "handoffs", "incoming-results", "prepared.json", "publish-dir",
    ]


@pytest.mark.parametrize("case", ["valid", "identity", "extra", "symlink"])
def test_worker_cli_validates_downloaded_assignment(
    tmp_path: Path, project_root: Path, case: str,
) -> None:
    worker_id = "worker-01"
    write_prepare_worker_fixture(tmp_path, worker_id=worker_id)
    assignment = prepare_worker_handoff_path(
        state_root=tmp_path, worker_id=worker_id,
    )
    inbox = tmp_path / "inbox"
    inbox.mkdir()
    assignment = assignment.rename(inbox / "assignment.json")
    result_path = tmp_path / "results/terminal.json"
    cache = tmp_path / "custom cache" / "worker.db"
    cache.parent.mkdir()
    note = cache.parent / "note.txt"
    note.write_text("keep", encoding="utf-8")
    if case == "identity":
        payload = json.loads(assignment.read_text())
        payload["worker_id"] = "invalid-worker"
        assignment.write_text(json.dumps(payload))
    elif case == "extra":
        (assignment.parent / "unexpected.json").write_text("{}")
    elif case == "symlink":
        file = tmp_path / "external.json"
        assignment.replace(file)
        assignment.symlink_to(file)
    result = subprocess.run(
        [
            sys.executable, str(project_root / "src/pipeline_run.py"), "worker",
            "--prepare-to-worker-handoff", str(assignment), "--worker-to-aggregate-handoff", str(result_path),
            "--worker-cache", str(cache),
        ],
        cwd=project_root, capture_output=True, text=True, check=False,
    )
    assert result.stdout, result.stderr
    payload = json.loads(result.stdout)
    if case == "valid":
        assert result.returncode == 0, result.stderr
        assert result_path == Path(payload["handoff_path"])
        assert result_path.is_file()
        assert assignment.is_file()
        assert cache.is_file()
        handoff = json.loads(result_path.read_text())
        assert handoff["worker_id"] == payload["worker_id"] == worker_id
        assert "batch_id" not in payload and "batch_id" not in handoff
        assert note.read_text(encoding="utf-8") == "keep"
    else:
        assert result.returncode != 0
        assert {"identity": "invalid worker ID", "extra": "unexpected", "symlink": "symlink"}[case] in payload["error_reason"]
        assert not result_path.exists()


def test_workflow_namespaces_artifacts_and_passes_handoff_paths(project_root: Path) -> None:
    workflow = project_root / ".github/workflows/_pipeline-run-batch.yml"
    source = workflow.read_text(encoding="utf-8")
    assert all(
        retired not in source for retired in (
            ".workflow_state/", ".debug_artifacts/", "check-cache.sqlite3",
            "steps.batch_directory.outputs.path", "env.CACHE_LOG_PATH",
        )
    )
    jobs = yaml.safe_load(source)["jobs"]
    workers = {step.get("name"): step for step in jobs["run_workers"]["steps"]}
    aggregate = {step.get("name"): step for step in jobs["aggregate_and_publish"]["steps"]}
    prepare = next(step for step in jobs["prepare_run"]["steps"] if step.get("id") == "batch")
    for step, paths in (
        (prepare, ("--config", "--prepare-to-worker-handoffs-dir", "--prepare-to-aggregate-handoff")),
        (workers["Process worker assignment"], (
            "--prepare-to-worker-handoff", "--worker-to-aggregate-handoff", "--worker-cache",
        )),
        (aggregate["Aggregate batch outputs"], (
            "--prepare-to-aggregate-handoff", "--worker-handoffs-dir",
            "--publish-output-dir", "--merged-worker-cache-path",
        )),
    ):
        for path in paths:
            assert f"{path} " in step["run"]
        assert "--state-root" not in step["run"]
        assert "--source-root" not in step["run"]
        assert "--batch-id" not in step["run"]
        assert not any(
            f"{flag} " in step["run"]
            for flag in ("--worker-id", "--config-name", "--audit-output", "--failure-marker")
        )
    assert jobs["run_workers"]["strategy"]["matrix"] == {
        "worker_id": "${{ fromJSON(needs.prepare_run.outputs.worker_ids_json) }}",
    }
    assignment = workers["Download worker input artifact"]
    completion = aggregate["Download prepared batch artifact"]
    destination = "${{ env.HANDOFFS_DIR }}"
    assert assignment["with"]["path"] == completion["with"]["path"] == destination
    assert aggregate["Download Worker results"]["with"]["path"] == destination
    attempt = "${{ needs.prepare_run.outputs.batch_id }}"
    prepare_attempt = "${{ steps.identity.outputs.batch_id }}"
    assert assignment["uses"] == completion["uses"] == "actions/download-artifact@v8"
    assert assignment["with"]["name"] == f"prepare-to-${{{{ matrix.worker_id }}}}-{attempt}"
    assert completion["with"]["name"] == f"prepare-to-aggregate-{attempt}"
    assert aggregate["Download Worker results"]["with"]["pattern"] == f"worker-*-to-aggregate-{attempt}"
    prepare_steps = jobs["prepare_run"]["steps"]
    upload_prepared = next(s for s in prepare_steps if s.get("name") == "Upload prepared batch artifact")
    upload_assignment = next(s for s in prepare_steps if "UPLOAD_WORKER_ID" in s.get("env", {}))
    upload_result = workers["Upload Worker result"]
    assert upload_prepared["with"]["name"] == f"prepare-to-aggregate-{prepare_attempt}"
    assert upload_assignment["with"]["name"] == f"prepare-to-${{{{ env.UPLOAD_WORKER_ID }}}}-{prepare_attempt}"
    assert upload_result["with"]["name"] == f"${{{{ matrix.worker_id }}}}-to-aggregate-{attempt}"
    assert all(step["with"]["archive"] is True for step in (upload_prepared, upload_assignment, upload_result))
