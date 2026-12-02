"""Exercise the boundary between the stage CLI and the GitHub Actions workflow."""

import json
import os
import re
import subprocess
from pathlib import Path

import pytest
import yaml

from tests.support.worker_result_support import filtered_input_row
from workflow_pipeline.pipeline_run.commands import build_parser
from workflow_pipeline.prepare import config as prepare_config
from workflow_pipeline.prepare.pipeline_config import PipelineConfigLoader
from workflow_pipeline.worker.config import WorkerRuntimeConfig
from workflow_pipeline.worker import routing
from workflow_pipeline.worker.worker_to_aggregate_manifest import InputDomainResultRow


def test_stage_cli_exposes_stage_commands() -> None:
    help_text = build_parser().format_help()
    commands = set(re.search(r"\{([^}]+)\}", help_text)[1].split(","))
    assert commands == {"prepare", "worker", "aggregate"}


@pytest.mark.parametrize(("command", "retired"), [
    ("prepare", ("--batch-id", "batch-1-attempt-1")),
    ("prepare", ("--run-id", "1")),
    ("prepare", ("--run-attempt", "1")),
    ("prepare", ("--assignments-dir", "assignments")),
    ("prepare", ("--worker-ids-json", '["worker-01"]')),
    ("worker", ("--batch-id", "batch-1-attempt-1")),
    ("worker", ("--assignment", "assigned.json")),
    ("worker", ("--work-dir", "scratch")),
    ("worker", ("--baseline-cache", "baseline.sqlite3")),
    ("aggregate", ("--batch-id", "batch-1-attempt-1")),
    ("aggregate", ("--worker-results-dir", "results")),
    ("aggregate", ("--worker-ids-json", '["worker-01"]')),
    ("prepare", ("--handoff-output", "prepared.json")),
    ("worker", ("--result-output", "result.json")),
    ("worker", ("--worker-id", "worker-01")),
    ("worker", ("--config-name", "direct")),
    ("aggregate", ("--prepare-handoff", "prepared.json")),
    ("aggregate", ("--config-name", "direct")),
    ("aggregate", ("--output-root", "output")),
    ("aggregate", ("--cache-output", "cache.sqlite3")),
    ("aggregate", ("--merged-worker-cache", "cache.sqlite3")),
    ("aggregate", ("--audit-output", "audit.jsonl")),
    ("aggregate", ("--failure-marker", "failure.json")),
])
def test_stage_cli_rejects_retired_arguments(command, retired, capsys) -> None:
    args = {
        "prepare": [
            "--config", "direct.yaml", "--prepare-to-aggregate-handoff", "prepared.json",
            "--prepare-to-worker-handoffs-dir", "assignments", "--worker-count", "1",
        ],
        "worker": [
            "--prepare-to-worker-handoff", "assignment.json",
            "--worker-to-aggregate-handoff", "terminal.json", "--worker-cache", "worker.sqlite3",
        ],
        "aggregate": [
            "--prepare-to-aggregate-handoff", "prepared.json", "--worker-handoffs-dir", "results",
            "--publish-output-dir", "output", "--merged-worker-cache-path", "cache.sqlite3",
        ],
    }
    with pytest.raises(SystemExit) as error:
        build_parser().parse_args([command, *args[command], *retired])
    assert error.value.code == 2
    assert f"unrecognized arguments: {retired[0]}" in capsys.readouterr().err


def test_workflow_keeps_stage_commands_at_their_entry_point(project_root: Path) -> None:
    workflow = project_root / ".github/workflows/_pipeline-run-batch.yml"
    jobs = yaml.safe_load(workflow.read_text(encoding="utf-8"))["jobs"]
    commands = {
        "prepare_run": "prepare",
        "run_workers": "worker",
        "aggregate_and_publish": "aggregate",
    }
    assert jobs.keys() == commands.keys()
    for job, details in jobs.items():
        scripts = "\n".join(step.get("run", "") for step in details.get("steps", []))
        assert re.findall(r"\./src/pipeline_run\.py (\S+)", scripts) == [commands[job]]


def test_source_identity_rules_live_with_prepare() -> None:
    from workflow_pipeline.prepare.pipeline_config import SourceOverrideConfig

    source = SourceOverrideConfig.model_validate(
        {"id": "  blocked  ", "enabled": False, "input": {"type": "file", "location": "input"}}
    )
    assert isinstance(source, prepare_config.SourceConfig)
    assert source.id == "blocked"
    seen = {"blocked"}
    with pytest.raises(ValueError, match="duplicate source id 'blocked'"):
        prepare_config.register_source_id(source.id, seen)
    with pytest.raises(ValueError, match="at least one enabled source"):
        prepare_config.validate_enabled_sources([source])


def test_prepare_config_and_handoffs_use_the_shared_namespace_rule() -> None:
    from workflow_pipeline.prepare import (
        pipeline_config,
        prepare_to_aggregate_manifest,
    )
    from workflow_pipeline.worker import assignment_manifest, handoff_identity

    pattern = handoff_identity.CONFIG_NAMESPACE_PATTERN
    assert pipeline_config.CONFIG_NAMESPACE_PATTERN is pattern
    assert prepare_to_aggregate_manifest.CONFIG_NAMESPACE_PATTERN is pattern
    assert assignment_manifest.CONFIG_NAMESPACE_PATTERN is pattern


def test_prepare_owns_config_loading_for_the_batch_lifecycle() -> None:
    from workflow_pipeline.pipeline_run import commands
    from workflow_pipeline.prepare import batch_writer, pipeline_config

    assert batch_writer.PipelineConfigLoader is pipeline_config.PipelineConfigLoader
    assert not hasattr(commands, "PipelineConfigLoader")


def test_worker_owns_nonterminal_transitions() -> None:
    assert routing.StageRouteTransition.__module__ == routing.__name__
    assert routing.stage_transition.__module__ == routing.__name__


def test_worker_owns_terminal_transitions_with_plain_string_codes() -> None:
    transition = routing.HostResolutionRoutingPolicy().skipped()
    assert type(transition).__module__ == routing.__name__
    assert type(transition.route_code) is str
    assert transition.route_code == "host_resolution_to_filtered_skipped"


def test_worker_result_validates_and_serializes_a_plain_string_route_code() -> None:
    payload = filtered_input_row()
    row = InputDomainResultRow.model_validate(payload)
    assert type(row.route_code) is str
    assert row.model_dump(mode="json") == payload


@pytest.mark.parametrize("profile", ["direct", "block"])
def test_config_callers_supply_only_the_profile_path_and_worker_count(
    project_root: Path, profile: str,
) -> None:
    workflows = project_root / ".github/workflows"
    caller = yaml.safe_load((workflows / f"pipeline-{profile}.yml").read_text())
    job = caller["jobs"]["batch"]
    assert job["uses"] == "./.github/workflows/_pipeline-run-batch.yml"
    assert job["with"] == {"config_path": f"config/{profile}.yaml", "worker_count": 18}
    assert job["secrets"] == "inherit"
    assert not job.get("needs")
    assert not job.get("if")
    reusable = yaml.safe_load((workflows / "_pipeline-run-batch.yml").read_text())
    assert set(reusable[True]["workflow_call"]["inputs"]) == {
        "config_path", "worker_count", "worker_log_level", "aggregate_log_level",
    }


def test_scheduled_direct_dispatches_block_only_after_a_successful_batch(project_root: Path) -> None:
    workflows = project_root / ".github/workflows"
    direct = yaml.safe_load((workflows / "pipeline-direct.yml").read_text())
    block = yaml.safe_load((workflows / "pipeline-block.yml").read_text())
    assert direct[True] == {"schedule": [{"cron": "0 20 * * *"}], "workflow_dispatch": None}
    assert block[True] == {"workflow_dispatch": None}
    assert set(direct["jobs"]) == {"batch", "dispatch_block"}
    assert set(block["jobs"]) == {"batch"}
    dispatch = direct["jobs"]["dispatch_block"]
    assert dispatch["needs"] == "batch"
    assert dispatch["if"] == "${{ success() && github.event_name == 'schedule' }}"
    assert direct["permissions"]["actions"] == "read"
    assert dispatch["permissions"] == {"actions": "write"}


def test_pipeline_holds_one_queue_for_both_profiles_and_cache_cleanup(project_root: Path) -> None:
    workflows = project_root / ".github/workflows"
    direct = yaml.safe_load((workflows / "pipeline-direct.yml").read_text())
    block = yaml.safe_load((workflows / "pipeline-block.yml").read_text())
    cleanup = yaml.safe_load((workflows / "pipeline-cleanup.yml").read_text())
    batch = yaml.safe_load((workflows / "_pipeline-run-batch.yml").read_text())
    for caller in (direct, block, cleanup):
        assert caller["concurrency"] == {"group": "worker-cache", "queue": "max"}
        assert all("concurrency" not in job for job in caller["jobs"].values())
    assert "concurrency" not in batch
    assert all("concurrency" not in job for job in batch["jobs"].values())
    assert cleanup[True]["workflow_run"] == {
        "workflows": [block["name"]],
        "types": ["completed"],
    }
    assert not (workflows / "pipeline.yml").exists()


@pytest.mark.parametrize(
    ("name", "manual_files"),
    [
        (
            "direct",
            {
                "manually_selected_for_filtered": "manual_inputs/manually_selected_for_filtered/direct.txt",
                "manually_excluded_from_sources": "manual_inputs/manually_excluded_from_sources/direct.txt",
                "manually_added": "manual_inputs/manually_added/direct.txt",
            },
        ),
        (
            "block",
            {"manually_excluded_from_sources": "manual_inputs/manually_excluded_from_sources/block.txt"},
        ),
    ],
)
def test_live_profiles_configure_manual_files_and_use_shared_processing_defaults(
    project_root: Path, name: str, manual_files: dict[str, str],
) -> None:
    path = project_root / "config" / f"{name}.yaml"
    profile = yaml.safe_load(path.read_text())
    assert profile["prepare"]["manual_inputs"] == manual_files
    assert "runtime" not in profile["worker"]
    effective = PipelineConfigLoader().load(path)
    assert effective["manual_inputs"] == manual_files
    assert all((project_root / file_path).is_file() for file_path in manual_files.values())
    assert effective["worker_runtime"] == WorkerRuntimeConfig().model_dump()
    assert {source["fetch"]["request_timeout"] for source in effective["sources"]} == {30.0}


@pytest.mark.parametrize(
    ("worker_count", "override", "runtime", "expected"),
    [
        pytest.param("3", "2", "60", (2, 60), id="repository-override"),
        pytest.param("3", " \t", "", (3, 19800), id="blank-override"),
        pytest.param("20", "", "", (20, 19800), id="worker-count-default"),
        pytest.param("1", "", "1", (1, 1), id="minimum-settings"),
        pytest.param("10", "\u00a0+٠_٨\u00a0", "19_800", (8, 19800), id="decimal-strings"),
        pytest.param("21", "", "", "worker_count", id="too-many-workers"),
        pytest.param("3.5", "", "", "worker_count", id="fractional-worker-count"),
        pytest.param("0", "", "", "worker_count", id="zero-workers"),
        pytest.param("3", "4", "", "PIPELINE_RUN_MAX_PARALLEL_WORKERS", id="override-too-high"),
        pytest.param("3", "0", "", "PIPELINE_RUN_MAX_PARALLEL_WORKERS", id="zero-concurrency"),
        pytest.param("3", "", "19801", "PIPELINE_MAX_RUNTIME_SECONDS", id="runtime-too-high"),
        pytest.param("3", "", "-1", "PIPELINE_MAX_RUNTIME_SECONDS", id="negative-runtime"),
        pytest.param("3", "", "18446744073709551617", "PIPELINE_MAX_RUNTIME_SECONDS", id="overflow"),
    ],
)
def test_inline_settings_validation(
    project_root: Path, tmp_path: Path, worker_count: str, override: str,
    runtime: str, expected: tuple[int, int] | str,
) -> None:
    workflow = project_root / ".github/workflows/_pipeline-run-batch.yml"
    prepare = yaml.safe_load(workflow.read_text(encoding="utf-8"))["jobs"]["prepare_run"]
    step = next(step for step in prepare["steps"] if step.get("id") == "validate")
    assert step["shell"] == "bash"
    assert step["env"]["WORKER_COUNT"] == "${{ inputs.worker_count }}"
    assert "MAX_PARALLEL_WORKERS_DEFAULT" not in step["env"]
    output = tmp_path / "workflow-output"
    sha = "a" * 40
    result = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", step["run"]],
        cwd=tmp_path,
        env={
            **os.environ,
            "WORKER_COUNT": worker_count,
            "LAST_WORKER_SLOT": step["env"]["LAST_WORKER_SLOT"],
            "PIPELINE_RUN_MAX_PARALLEL_WORKERS": override,
            "PIPELINE_MAX_RUNTIME_SECONDS": runtime,
            "PIPELINE_PUBLISH_TARGET_BRANCH": "",
            "GITHUB_OUTPUT": str(output),
            "GITHUB_SHA": sha,
        },
        capture_output=True, text=True, check=False,
    )
    log = (tmp_path / "validate-settings.log").read_text(encoding="utf-8")
    settings = (tmp_path / "settings.json").read_text(encoding="utf-8")
    if isinstance(expected, str):
        assert result.returncode != 0
        assert expected in log
        assert settings == ""
        assert not output.exists()
        return

    assert result.returncode == 0, (log, result.stderr)
    parallel_workers, runtime_budget = expected
    assert json.loads(settings) == {
        "worker_count": int(worker_count),
        "max_parallel_workers": parallel_workers,
        "worker_runtime_budget_seconds": runtime_budget,
    }
    outputs = dict(line.split("=", 1) for line in output.read_text(encoding="utf-8").splitlines())
    assert outputs == {
        "worker_count": worker_count,
        "max_parallel_workers": str(parallel_workers),
        "worker_runtime_budget_seconds": str(runtime_budget),
        "target_branch": "main",
        "source_sha": sha,
    }

def test_settings_validation_reads_the_last_upload_slot(project_root: Path, tmp_path: Path) -> None:
    workflow = project_root / ".github/workflows/_pipeline-run-batch.yml"
    prepare = yaml.safe_load(workflow.read_text())["jobs"]["prepare_run"]
    validate = next(step["run"] for step in prepare["steps"] if step.get("id") == "validate")
    result = subprocess.run(
        ["bash", "-eo", "pipefail", "-c", validate],
        cwd=tmp_path,
        env={
            **os.environ, "WORKER_COUNT": "9", "LAST_WORKER_SLOT": "worker-08",
            "PIPELINE_RUN_MAX_PARALLEL_WORKERS": "", "PIPELINE_MAX_RUNTIME_SECONDS": "",
            "PIPELINE_PUBLISH_TARGET_BRANCH": "", "GITHUB_OUTPUT": str(tmp_path / "github-output"),
            "GITHUB_SHA": "a" * 40,
        },
        capture_output=True, text=True, check=False,
    )
    assert result.returncode == 1
    assert "worker_count must be between 1 and 8" in result.stdout
