"""Exercise the Actions credential gate with offline HTTP fixtures."""

import os
from pathlib import Path
import subprocess
from typing import Any

import pytest
import yaml


@pytest.fixture
def jobs(project_root: Path) -> dict[str, Any]:
    """Load the actual reusable workflow."""
    path = project_root / ".github/workflows/_pipeline-run-batch.yml"
    return yaml.safe_load(path.read_text(encoding="utf-8"))["jobs"]


@pytest.mark.parametrize(
    ("ipinfo", "publish", "ipinfo_response", "publish_response", "exit_status"),
    [
        pytest.param("", "", "valid", "valid", 0, id="no-secrets"),
        pytest.param("ipinfo-fixture", "", "valid", "valid", 0, id="ipinfo-only"),
        pytest.param("", "publish-fixture", "valid", "valid", 0, id="publish-only"),
        pytest.param("ipinfo-fixture", "publish-fixture", "valid", "valid", 0, id="both"),
        pytest.param("ipinfo-fixture", "publish-fixture", "401", "valid", 1, id="ipinfo-rejected"),
        pytest.param("ipinfo-fixture", "publish-fixture", "valid", "401", 1, id="publish-rejected"),
        pytest.param("ipinfo-fixture", "", "malformed", "valid", 1, id="malformed-body"),
        pytest.param("", "publish-fixture", "valid", "malformed", 1, id="malformed-github-body"),
        pytest.param("ipinfo-fixture", "", "429", "valid", 1, id="rate-limited"),
        pytest.param("", "publish-fixture", "valid", "transport", 1, id="transport"),
        pytest.param(" ", "publish-fixture", "valid", "valid", 1, id="blank-present-secret"),
    ],
)
def test_actions_checks_configured_api_tokens(
    tmp_path: Path, jobs: dict[str, Any], ipinfo: str, publish: str,
    ipinfo_response: str, publish_response: str, exit_status: int,
) -> None:
    """Check every supplied secret through the real Bash step and offline HTTP fixtures."""
    steps = jobs["prepare_run"]["steps"]
    secret = "${{ secrets.IPINFO_API_TOKEN }}"
    probe = next(step for step in steps if secret in step.get("env", {}).values())
    _install_api_probe_transport(tmp_path)
    result = subprocess.run(
        ["bash", "--noprofile", "--norc", "-c", probe["run"]],
        cwd=tmp_path,
        env={
            "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}",
            "GITHUB_API_URL": "https://example.invalid",
            "IPINFO_API_TOKEN": ipinfo,
            "PIPELINE_PUBLISH_TOKEN": publish,
            "TEST_IPINFO_RESPONSE": ipinfo_response,
            "TEST_PUBLISH_RESPONSE": publish_response,
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == exit_status, result
    expected_names = []
    for name, token, url in (
        ("ipinfo", ipinfo, "https://api.ipinfo.io/lite/1.1.1.1"),
        ("publish", publish, "https://example.invalid/rate_limit"),
    ):
        if not token.strip():
            assert not (tmp_path / f"{name}-auth").exists()
            continue
        expected_names.append(name)
        assert (tmp_path / f"{name}-auth").read_text().splitlines() == [
            f"Authorization: Bearer {token.strip()}"
        ]
        arguments = (tmp_path / f"{name}-arguments").read_text().splitlines()
        assert arguments[-1] == url and "10" in arguments
        assert token.strip() not in "\n".join(arguments)
        assert token.strip() not in result.stdout + result.stderr
    requests = tmp_path / "curl-requests"
    assert (requests.read_text().splitlines() if requests.exists() else []) == expected_names


def _install_api_probe_transport(directory: Path) -> None:
    """Provide a separate fixture response and request record for each endpoint."""
    curl = directory / "curl"
    curl.write_text(
        """#!/bin/bash
case "${!#}" in
  https://api.ipinfo.io/lite/1.1.1.1)
    name=ipinfo
    response=$TEST_IPINFO_RESPONSE
    body='{"country_code":"US"}'
    ;;
  https://example.invalid/rate_limit)
    name=publish
    response=$TEST_PUBLISH_RESPONSE
    body='{"resources":{"core":{"limit":5000}}}'
    ;;
  *) exit 90 ;;
esac
printf '%s\n' "$name" >> curl-requests
cat > "$name-auth"
printf '%s\n' "$@" > "$name-arguments"
case "$response" in
  valid) printf '%s\n200' "$body" ;;
  malformed) printf '{}\n200' ;;
  transport) exit 28 ;;
  *) printf '{}\n%s' "$response" ;;
esac
""",
        encoding="utf-8",
    )
    curl.chmod(0o700)


def test_actions_credential_gate_precedes_prepare(jobs: dict[str, Any]) -> None:
    """Only the probe step receives the credential pair and gates batch preparation."""
    prepare = jobs["prepare_run"]
    steps = {step.get("name"): step for step in prepare["steps"]}
    probe = steps["Check configured API tokens"]
    assert probe["env"] == {
        "IPINFO_API_TOKEN": "${{ secrets.IPINFO_API_TOKEN }}",
        "PIPELINE_PUBLISH_TOKEN": "${{ secrets.PIPELINE_PUBLISH_TOKEN }}",
    }
    assert not (set(probe["env"]) & set(prepare["env"]))
    assert not probe.get("if") and not probe.get("continue-on-error")
    assert list(steps).index("Check configured API tokens") < list(steps).index(
        "Build committed batch state"
    )


def test_prepare_consumes_planned_identity_and_worker_ids(jobs: dict[str, Any]) -> None:
    prepare = jobs["prepare_run"]
    steps = {step.get("id"): step for step in prepare["steps"]}
    identity = "${{ steps.identity.outputs.batch_id }}"
    assert prepare["outputs"]["batch_id"] == identity
    assert steps["batch"]["env"]["BATCH_ID"] == identity
    assert steps["batch"]["env"]["WORKER_IDS_JSON"] == "${{ steps.validate.outputs.worker_ids_json }}"
    script = steps["batch"]["run"]
    assert '--batch-id "$BATCH_ID"' in script
    assert '--worker-ids-json "$WORKER_IDS_JSON"' in script
    assert "--run-id" not in script and "--worker-count" not in script


@pytest.mark.parametrize(
    ("state", "status"),
    [("aggregated", 0), ("failed", 1), ("not_ready", 1), ("", 23)],
)
def test_aggregate_runs_one_barrier_and_exports_result_before_exit(
    tmp_path: Path, jobs: dict[str, Any], state: str, status: int,
) -> None:
    steps = jobs["aggregate_and_publish"]["steps"]
    aggregate = next(step for step in steps if step.get("name") == "Aggregate batch outputs")
    stub = tmp_path / "src" / "pipeline_run.py"
    stub.parent.mkdir()
    stub.write_text(
        '#!/bin/bash\n'
        'test "$1" = aggregate || exit 64\n'
        'if [ -n "$FIXTURE_STATE" ]; then printf \'{"state":"%s"}\\n\' "$FIXTURE_STATE"; fi\n'
        'exit "$FIXTURE_STATUS"\n'
    )
    stub.chmod(0o700)
    script = aggregate["run"].replace(
        "${{ needs.prepare_run.outputs.batch_id }}", "batch-1-attempt-1"
    ).replace("${{ inputs.aggregate_log_level }}", "warning")
    output_path = tmp_path / "github-output"
    output_path.touch()
    result = subprocess.run(
        ["bash", "--noprofile", "--norc", "-c", script],
        cwd=tmp_path,
        env={
            "PATH": os.environ["PATH"],
            "AGGREGATE_LOG_PATH": "aggregate.log",
            "GITHUB_OUTPUT": str(output_path),
            "FIXTURE_STATE": state,
            "FIXTURE_STATUS": str(status),
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == status, result.stderr
    assert output_path.read_text().splitlines() == ([f"state={state}"] if state else [])
    assert aggregate["id"] == "aggregate_state"
    assert all("pipeline_run.py validate-aggregate" not in step.get("run", "") for step in steps)


def test_worker_failure_gate_uses_finalization_and_step_outcomes(jobs: dict[str, Any]) -> None:
    steps = {step.get("id"): step for step in jobs["run_workers"]["steps"]}
    assert steps["finalize_failure"]["if"] == (
        "${{ always() && steps.finalize_success.outcome != 'success' }}"
    )
    main_condition = next(
        line for line in steps["fail_worker"]["run"].splitlines()
        if line.startswith('if [ -n "${failed_steps}" ]')
    )
    assert main_condition == (
        'if [ -n "${failed_steps}" ] || '
        '[ "${{ steps.finalize_success.outcome }}" != "success" ]; then'
    )


def test_prepare_batch_uses_supplied_plan(tmp_path: Path, monkeypatch, capsys) -> None:
    from types import SimpleNamespace

    from workflow_pipeline.pipeline_run import commands

    config = {"config_name": "direct"}

    def load_config(_loader, path: Path):
        assert path == tmp_path / "direct.yaml"
        return config

    def prepare_batch(**kwargs):
        assert kwargs["config"] is config
        assert kwargs["batch_id"] == "batch-123-attempt-2"
        assert kwargs["worker_ids"] == ["worker-02", "worker-01"]
        return SimpleNamespace(worker_manifests=[
            SimpleNamespace(worker_id=worker_id) for worker_id in kwargs["worker_ids"]
        ])

    def unexpected_worker_id_generation(_count: int):
        pytest.fail("the authored worker list was regenerated")

    monkeypatch.setattr(commands.PipelineConfigLoader, "load", load_config)
    monkeypatch.setattr(commands, "prepare_batch", prepare_batch)
    monkeypatch.setattr(commands, "write_prepared_batch", lambda *args, **kwargs: [])
    monkeypatch.setattr(commands, "default_worker_ids", unexpected_worker_id_generation)
    assert commands.main([
        "prepare-batch", "--source-root", str(tmp_path), "--config", "direct.yaml",
        "--batch-id", "batch-123-attempt-2", "--worker-ids-json", '["worker-02","worker-01"]',
    ]) == 0
    assert '"batch_id": "batch-123-attempt-2"' in capsys.readouterr().out


@pytest.mark.parametrize(
    "args",
    [
        ["--batch-id", "../outside", "--worker-ids-json", '["worker-01"]'],
        ["--batch-id", "batch-1-attempt-1", "--worker-ids-json", '["worker-01","worker-01"]'],
        ["--batch-id", "batch-1-attempt-1", "--worker-ids-json", '["../worker-01"]'],
        ["--batch-id", "batch-1-attempt-1", "--worker-ids-json", "[]"],
        ["--batch-id", "batch-1-attempt-1", "--run-attempt", "2"],
        ["--run-id", "1"],
    ],
)
def test_prepare_rejects_invalid_plan_arguments(tmp_path: Path, args: list[str]) -> None:
    from workflow_pipeline.pipeline_run.commands import main

    with pytest.raises(SystemExit) as error:
        main(["prepare-batch", "--source-root", str(tmp_path), "--config", "direct.yaml", *args])
    assert error.value.code == 2
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("marker_exists", [False, True])
def test_failed_aggregate_stages_diagnostics_with_optional_marker(
    tmp_path: Path, jobs: dict[str, Any], marker_exists: bool,
) -> None:
    batch_id = "batch-1-attempt-1"
    marker = tmp_path / ".workflow_state" / "aggregate" / batch_id / "failed.json"
    if marker_exists:
        marker.parent.mkdir(parents=True)
        marker.write_text('{"failure_reason":"fixture"}\n')
    stub = tmp_path / "src" / "pipeline_run.py"
    stub.parent.mkdir()
    stub.write_text('#!/bin/bash\ntest "$1" = handoff-export-diagnostic\n')
    stub.chmod(0o700)

    steps = jobs["aggregate_and_publish"]["steps"]
    stage = next(step for step in steps if step.get("name") == "Stage aggregate log artifact")
    script = stage["run"]
    for key, value in (
        ("steps.aggregate_state.outputs.state", "failed"),
        ("needs.prepare_run.outputs.batch_id", batch_id),
        ("inputs.config_name", "direct"),
    ):
        script = script.replace("${{ " + key + " }}", value)
    result = subprocess.run(
        ["bash", "--noprofile", "--norc", "-c", script],
        cwd=tmp_path,
        env={
            "PATH": os.environ["PATH"],
            "AGGREGATE_LOG_PATH": "logs/aggregate.log",
            "CACHE_LOG_PATH": "logs/cache.log",
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    bundle = tmp_path / ".debug_artifacts" / "upload_bundle" / f"debug-pipeline-run-log-direct-{batch_id}"
    assert (bundle / "runtime-logs" / "direct--aggregate.log").is_file()
    staged = bundle / "aggregate" / "failed.json"
    if marker_exists:
        assert staged.read_bytes() == marker.read_bytes()
    else:
        assert not staged.exists()
