"""Check workflow handoff restore identity through the actual CLI."""

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.support.handoff_test_support import (
    prepare_aggregate_handoff_path,
    prepare_worker_handoff_path,
    worker_aggregate_handoff_path,
    write_prepare_aggregate_fixture,
    write_prepare_worker_fixture,
)
from tests.support.public_suffix_test_support import fixture_public_suffix_snapshot
from tests.support.workflow_step_support import run_bash_step
from workflow_pipeline.worker.worker_to_aggregate_manifest import (
    WorkerAggregateManifest,
    write_worker_aggregate_manifest,
)


def test_prepare_cli_uses_explicit_input_and_outputs(tmp_path: Path, project_root: Path) -> None:
    """Verify prepare CLI uses explicit input and outputs."""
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
            sys.executable,
            str(project_root / "src/pipeline_run.py"),
            "prepare",
            "--config",
            str(config),
            "--worker-count",
            "2",
            "--prepare-to-aggregate-handoff",
            str(completion),
            "--prepare-to-worker-handoffs-dir",
            str(assignments),
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert (
        "Run preparation balance registrable_domains_per_worker=0..1 "
        "input_domains_per_worker=0..1"
    ) in result.stderr
    assert "largest_registrable_domain=example.com" in result.stderr
    payload = json.loads(result.stdout)
    workers = ["worker-01", "worker-02"]
    worker_paths = {
        worker_id: str(assignments / f"prepare-to-{worker_id}.json")
        for worker_id in workers
    }
    assert payload == {
        "committed_paths": sorted([str(completion), *worker_paths.values()]),
        "config_name": "fixture.v2",
        "prepare_to_aggregate_handoff_path": str(completion),
        "expected_workers": workers,
        "prepare_to_worker_handoff_paths": worker_paths,
    }
    handoff = json.loads((tmp_path / completion).read_text())
    assert handoff.keys() == {
        "config_name", "public_suffix_snapshot", "output", "worker_ids",
        "excluded_source_hosts", "manually_added_domains", "preparation_terminal_rows",
        "source_metadata", "source_records", "source_diagnostics",
    }
    assert handoff["worker_ids"] == workers
    for worker_id, path in worker_paths.items():
        assignment = json.loads((tmp_path / path).read_text())
        assert assignment["worker_id"] == worker_id
        assert assignment.keys() == {
            "worker_id", "config_name", "public_suffix_snapshot",
            "runtime_spec", "prepared_metadata",
        }


PREPARE_UPLOAD_WORKER = "worker-01"
RUN_ATTEMPT = "2"


def _prepare_report_roster(
    root: Path, case: str, canonical: Path, emitted: Path, paths: tuple[str | None, str | None],
) -> tuple[list[str], dict[str, str | None]]:
    aggregate_path, worker_path = paths
    worker_paths = {PREPARE_UPLOAD_WORKER: worker_path}
    expected_workers = [PREPARE_UPLOAD_WORKER]
    if case == "missing-id":
        worker_paths.clear()
    elif case == "extra-id":
        extra_path = emitted.with_name("prepare-to-worker-02.json")
        extra_path.write_bytes(canonical.read_bytes())
        worker_paths["worker-02"] = extra_path.relative_to(root).as_posix()
    elif case == "duplicate-path":
        worker_paths[PREPARE_UPLOAD_WORKER] = aggregate_path
    elif case == "wrong-count":
        expected_workers = []
        worker_paths.clear()
    elif case == "nonconsecutive-slot":
        expected_workers = ["worker-02"]
        worker_paths = {"worker-02": worker_path}
    return expected_workers, worker_paths


def _stage_prepare_upload_files(
    tmp_path: Path, canonical: Path, other: Path, case: str,
) -> tuple[Path, Path]:
    emitted = tmp_path / "published" / canonical.name
    emitted.parent.mkdir()
    other_emitted = emitted.parent / other.name
    other_emitted.write_bytes(other.read_bytes())
    if case == "directory":
        emitted.mkdir()
    elif case == "symlink":
        emitted.symlink_to(canonical)
    elif case != "missing":
        if case == "glob":
            emitted = emitted.with_name("*.json")
        emitted.write_bytes(canonical.read_bytes())
    if case == "symlink-parent":
        (tmp_path / "redirect").symlink_to(emitted.parent, target_is_directory=True)
        emitted = tmp_path / "redirect" / emitted.name
    return emitted, other_emitted


def _prepare_upload_report(tmp_path: Path, handoff: str, case: str) -> dict[str, Any]:
    write_prepare_aggregate_fixture(tmp_path)
    write_prepare_worker_fixture(tmp_path, worker_id=PREPARE_UPLOAD_WORKER)
    aggregate = prepare_aggregate_handoff_path(state_root=tmp_path)
    worker = prepare_worker_handoff_path(
        state_root=tmp_path, worker_id=PREPARE_UPLOAD_WORKER,
    )
    canonical, other = (aggregate, worker) if handoff == "aggregate" else (worker, aggregate)
    emitted, other_emitted = _stage_prepare_upload_files(tmp_path, canonical, other, case)
    path = None if case == "null" else emitted.relative_to(tmp_path).as_posix()
    if handoff == "aggregate":
        aggregate_path, worker_path = path, other_emitted.relative_to(tmp_path).as_posix()
    else:
        aggregate_path, worker_path = other_emitted.relative_to(tmp_path).as_posix(), path
    roster, worker_paths = _prepare_report_roster(
        tmp_path, case, canonical, emitted, (aggregate_path, worker_path)
    )
    report_config = {}
    if case != "missing-config-name":
        report_config["config_name"] = (
            "../block" if case == "invalid-config-name" else "block.preview"
        )

    return {
        **report_config,
        "prepare_to_aggregate_handoff_path": aggregate_path,
        "prepare_to_worker_handoff_paths": worker_paths,
        "expected_workers": roster,
        "committed_paths": [aggregate.relative_to(tmp_path).as_posix(),
                            worker.relative_to(tmp_path).as_posix()],
    }


def _prepare_upload_build_step(project_root: Path) -> dict[str, Any]:
    workflow = project_root / ".github/workflows/_run-pipeline.yml"
    steps = yaml.safe_load(workflow.read_text())["jobs"]["prepare_run"]["steps"]
    upload = next(s for s in steps if s.get("name") == "Upload Prepare handoff for Aggregate")
    assert upload["uses"] == "actions/upload-artifact@v7"
    assert "include-hidden-files" not in upload["with"]
    assert upload["with"]["if-no-files-found"] == "error"
    build = next(step for step in steps if step.get("id") == "prepare_handoffs")
    setup = next(step for step in steps if step.get("name") == "Create fresh handoff directory")
    assert steps.index(setup) < steps.index(build)
    return build


def _install_prepare_upload_stub(tmp_path: Path) -> None:
    stub = tmp_path / "src/pipeline_run.py"
    stub.parent.mkdir()
    stub.write_text(
        "#!/bin/bash\n"
        '[[ "$1" == prepare && " $* " == *" --config config/block.preview.yaml "* ]] || exit 64\n'
        '[[ " $* " == *" --worker-count $WORKER_COUNT "* ]] || exit 64\n'
        '[[ " $* " == *" --prepare-to-worker-handoffs-dir handoffs "* ]] || exit 64\n'
        '[[ " $* " == *" --prepare-to-aggregate-handoff handoffs/prepare-to-aggregate.json "* ]]'
        ' || exit 64\n'
        'if [[ "$REFRESH_PSL" == true ]]; then\n'
        '  file="$XDG_CACHE_HOME/workflow-pipeline/public_suffix_list.dat"\n'
        '  mkdir -p "${file%/*}"\n'
        '  printf "fixture PSL\\n" > "$file.new"\n'
        '  if [[ -f "$file" ]]; then touch -r "$file" "$file.new"; fi\n'
        '  mv "$file.new" "$file"\n'
        'fi\n'
        'printf "%s\\n" "$PREPARE_REPORT"\n'
    )
    stub.chmod(0o700)


def _run_prepare_upload_build(
    tmp_path: Path, project_root: Path, report: dict[str, Any], *, refresh_psl: bool = False,
) -> subprocess.CompletedProcess[str]:
    build = _prepare_upload_build_step(project_root)
    _install_prepare_upload_stub(tmp_path)
    script = build["run"].replace("${{ inputs.config_path }}", "config/block.preview.yaml")
    env = {
        **os.environ,
        "GITHUB_OUTPUT": str(tmp_path / "github-output"),
        "HANDOFFS_DIR": "handoffs",
        "GITHUB_RUN_ATTEMPT": RUN_ATTEMPT,
        "WORKER_COUNT": "1",
        "XDG_CACHE_HOME": str(tmp_path / "psl-cache"),
        "REFRESH_PSL": str(refresh_psl).lower(),
        "PREPARE_REPORT": json.dumps(report),
    }
    return run_bash_step(script, flags=("-eo", "pipefail"), cwd=tmp_path, env=env)


@pytest.mark.parametrize(
    ("handoff", "case"),
    [
        (handoff, case)
        for handoff in ("aggregate", "worker")
        for case in ("present", "missing", "directory", "null", "symlink", "symlink-parent", "glob")
    ] + [("worker", case) for case in (
        "missing-id", "extra-id", "duplicate-path", "wrong-count",
        "invalid-config-name", "missing-config-name", "nonconsecutive-slot",
    )],
)
def test_prepare_uploads_use_emitted_paths(
    tmp_path: Path, project_root: Path, handoff: str, case: str,
) -> None:
    """Verify prepare uploads use emitted paths."""
    report = _prepare_upload_report(tmp_path, handoff, case)
    output = tmp_path / "github-output"
    result = _run_prepare_upload_build(tmp_path, project_root, report)
    assert (
        json.loads((tmp_path / "prepare.json").read_text())["prepare_to_worker_handoff_paths"]
        == report["prepare_to_worker_handoff_paths"]
    )
    assert "=== Write Prepare handoffs ===" in (tmp_path / "prepare.log").read_text()
    if case == "present":
        assert result.returncode == 0, result.stderr
        outputs = dict(line.split("=", 1) for line in output.read_text().splitlines())
        assert outputs["config_name"] == "block.preview"
        assert outputs["prepare_to_aggregate_handoff_path"] == (
            report["prepare_to_aggregate_handoff_path"]
        )
        assert json.loads(outputs["prepare_to_worker_handoff_paths"]) == (
            report["prepare_to_worker_handoff_paths"]
        )
        assert json.loads(outputs["worker_ids_json"]) == report["expected_workers"]
        for recipient, source in (
            ("aggregate", report["prepare_to_aggregate_handoff_path"]),
            *report["prepare_to_worker_handoff_paths"].items(),
        ):
            staged = tmp_path / "handoffs" / f"prepare-to-{recipient}-attempt-{RUN_ATTEMPT}.json"
            assert staged.read_bytes() == (tmp_path / source).read_bytes()
    else:
        assert result.returncode != 0
        reason = (
            "Prepare handoff path must be a regular file"
            if case in {"missing", "directory", "symlink", "symlink-parent"}
            else "Prepare did not report"
        )
        assert reason in (tmp_path / "prepare.log").read_text()
        assert not output.exists()


@pytest.mark.parametrize("case", ["reuse", "first-download", "refresh"])
def test_prepare_reports_psl_cache_refresh(
    tmp_path: Path, project_root: Path, case: str,
) -> None:
    """Report new or atomically replaced caches, including replacements with identical bytes."""
    psl_path = tmp_path / "psl-cache/workflow-pipeline/public_suffix_list.dat"
    if case != "first-download":
        psl_path.parent.mkdir(parents=True)
        psl_path.write_text("fixture PSL\n")
    report = _prepare_upload_report(tmp_path, "aggregate", "present")
    result = _run_prepare_upload_build(tmp_path, project_root, report, refresh_psl=case != "reuse")
    assert result.returncode == 0, result.stdout + result.stderr
    output = (tmp_path / "github-output").read_text().splitlines()
    assert ("public_suffix_cache_refreshed=true" in output) is (case != "reuse")
    assert psl_path.read_text() == "fixture PSL\n"


def _worker_upload_check_step(project_root: Path) -> dict[str, Any]:
    workflow = project_root / ".github/workflows/_run-pipeline.yml"
    steps = yaml.safe_load(workflow.read_text())["jobs"]["run_workers"]["steps"]
    upload_index = next(
        i for i, step in enumerate(steps) if step.get("id") == "upload_worker_result"
    )
    check, upload, failure_report = steps[upload_index - 1:upload_index + 2]
    assert "steps.process.outcome == 'failure'" in check["if"]
    assert "steps.process.outcome == 'success'" in check["if"]
    assert "steps.handoff_upload_path.outcome == 'success'" in upload["if"]
    assert upload["uses"] == "actions/upload-artifact@v7"
    assert upload["with"]["path"] == "${{ steps.handoff_upload_path.outputs.path }}"
    assert "include-hidden-files" not in upload["with"]
    assert upload["with"]["if-no-files-found"] == "error"
    assert failure_report["id"] == "report_worker_failure"
    assert failure_report["if"] == "${{ failure() }}"
    return check


@pytest.mark.parametrize(
    "case",
    ["success", "failure", "missing", "null", "symlink", "symlink-parent", "outside", "glob"],
)
def test_worker_upload_uses_emitted_handoff_path(
    tmp_path: Path, project_root: Path, case: str,
) -> None:
    """Verify worker upload uses emitted handoff path."""
    state_root = tmp_path / "runner"
    state_root.mkdir()
    worker_id = "worker-03"
    canonical = write_worker_aggregate_manifest(
        WorkerAggregateManifest(
            public_suffix_snapshot_sha256=fixture_public_suffix_snapshot()["sha256"],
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

    check = _worker_upload_check_step(project_root)
    output = tmp_path / "workflow-output"
    result = subprocess.run(
        ["bash", "-eo", "pipefail", "-c", check["run"]],
        cwd=state_root,
        env={
            **os.environ,
            "GITHUB_OUTPUT": str(output),
            "HANDOFFS_DIR": "handoffs",
            "WORKER_ID": worker_id,
            "GITHUB_RUN_ATTEMPT": RUN_ATTEMPT,
        },
        capture_output=True,
        text=True,
        check=False,
    )
    if case in {"success", "failure"}:
        assert result.returncode == 0, result.stderr
        staged = f"handoffs/{worker_id}-to-aggregate-attempt-{RUN_ATTEMPT}.json"
        assert output.read_text() == f"path={staged}\n"
        assert (state_root / staged).read_bytes() == emitted.read_bytes()
    else:
        assert result.returncode != 0
        assert not output.exists()


def test_aggregate_cli_uses_explicit_handoff_and_publish_paths(
    tmp_path: Path, project_root: Path,
) -> None:
    """Verify aggregate CLI uses explicit handoff and publish paths."""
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
    assert payload.keys() == {
        "state", "cache_merge_summary", "final_output_paths", "final_state_paths",
    }
    assert payload["final_state_paths"] == {"cache": str(cache)}
    assert (output_root / "output/filtered/block.txt").is_file()
    assert sorted(path.name for path in tmp_path.iterdir()) == [
        "cache", "handoffs", "incoming-results", "prepared.json", "publish-dir",
    ]


@pytest.mark.parametrize("case", ["valid", "missing", "identity", "extra", "symlink"])
def test_worker_cli_validates_downloaded_assignment(
    tmp_path: Path, project_root: Path, case: str,
) -> None:
    """Verify worker CLI validates downloaded assignment."""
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
    if case == "missing":
        assignment.unlink()
    elif case == "identity":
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
            sys.executable,
            str(project_root / "src/pipeline_run.py"),
            "worker",
            "--prepare-to-worker-handoff",
            str(assignment),
            "--worker-to-aggregate-handoff",
            str(result_path),
            "--worker-cache",
            str(cache),
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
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
        assert payload.keys() == {
            "worker_id", "overall_conclusion", "error_reason",
            "handoff_path", "handoff_recording_error",
        }
        assert handoff.keys() == {
            "worker_id", "conclusion", "public_suffix_snapshot_sha256",
            "registrable_domain_results", "input_domain_results", "cache",
        }
    else:
        expected = {
            "missing": "prepare worker configuration is missing",
            "identity": "invalid worker ID",
            "extra": "unexpected Worker input files:",
            "symlink": "symlink",
        }
        assert result.returncode == 1
        assert payload["overall_conclusion"] == "failure"
        assert expected[case] in payload["error_reason"]
        if case == "extra":
            assert "unexpected.json" in payload["error_reason"]
        assert payload["handoff_path"] is None
        assert payload["handoff_recording_error"] is None
        assert not result_path.exists()
        assert not cache.exists()
    assert note.read_text(encoding="utf-8") == "keep"


def test_workflow_matches_artifact_names_and_passes_handoff_paths(project_root: Path) -> None:
    """Verify handoff uploads and downloads agree on names and destination paths."""
    workflow = project_root / ".github/workflows/_run-pipeline.yml"
    jobs = yaml.safe_load(workflow.read_text(encoding="utf-8"))["jobs"]
    workers = {step.get("name"): step for step in jobs["run_workers"]["steps"]}
    aggregate = {step.get("name"): step for step in jobs["aggregate_and_publish"]["steps"]}
    prepare = next(
        step for step in jobs["prepare_run"]["steps"] if step.get("id") == "prepare_handoffs"
    )
    for step, flags in (
        (
            prepare,
            (
                "--config", "--prepare-to-worker-handoffs-dir", "--prepare-to-aggregate-handoff",
                "--worker-count",
            ),
        ),
        (
            workers["Process worker assignment"],
            (
                "--prepare-to-worker-handoff",
                "--worker-to-aggregate-handoff",
                "--worker-cache",
                "--log-level",
                "--max-runtime-seconds",
            ),
        ),
        (
            aggregate["Aggregate pipeline outputs"],
            (
                "--prepare-to-aggregate-handoff",
                "--worker-handoffs-dir",
                "--publish-output-dir",
                "--merged-worker-cache-path",
                "--log-level",
            ),
        ),
    ):
        command = step["run"].split("./src/pipeline_run.py ", 1)[1].splitlines()
        end = next(i for i, line in enumerate(command) if not line.rstrip().endswith("\\"))
        assert tuple(
            line.strip().split(" ", 1)[0]
            for line in command[1:end + 1] if line.lstrip().startswith("--")
        ) == flags
    assert jobs["run_workers"]["strategy"]["matrix"] == {
        "worker_id": "${{ fromJSON(needs.prepare_run.outputs.worker_ids_json) }}",
    }
    _assert_artifact_names_and_paths(jobs["prepare_run"]["steps"], workers, aggregate)


def _assert_artifact_names_and_paths(
    prepare_steps: list[dict[str, Any]],
    workers: dict[str, Any],
    aggregate: dict[str, Any],
) -> None:
    assignment = workers["Download worker input artifact"]
    completion = aggregate["Download Prepare handoff"]
    results = aggregate["Download Worker results"]
    destination = "${{ env.HANDOFFS_DIR }}"
    for step in (assignment, completion, results):
        assert step["uses"] == "actions/download-artifact@v8"
        assert step["with"]["path"] == destination
        assert step["with"]["skip-decompress"] is True
        assert "github-token" not in step["with"] and "run-id" not in step["with"]
    suffix = "-attempt-${{ github.run_attempt }}.json"
    assert assignment["with"]["name"] == "prepare-to-${{ matrix.worker_id }}" + suffix
    assert completion["with"]["name"] == "prepare-to-aggregate" + suffix
    assert results["with"]["pattern"] == "worker-*-to-aggregate" + suffix
    upload_prepared = next(
        s for s in prepare_steps if s.get("name") == "Upload Prepare handoff for Aggregate"
    )
    upload_assignment = next(s for s in prepare_steps if "UPLOAD_WORKER_ID" in s.get("env", {}))
    upload_result = workers["Upload Worker result"]
    assert upload_prepared["with"]["path"] == f"{destination}/prepare-to-aggregate{suffix}"
    assert upload_assignment["with"]["path"] == (
        destination + "/prepare-to-${{ env.UPLOAD_WORKER_ID }}" + suffix
    )
    assert upload_result["with"]["path"] == "${{ steps.handoff_upload_path.outputs.path }}"
    assert workers["Validate worker result upload path"]["env"]["WORKER_ID"] == (
        "${{ matrix.worker_id }}"
    )
    for step in (upload_prepared, upload_assignment, upload_result):
        assert step["with"]["archive"] is False
        assert "name" not in step["with"]
