"""Exercise the boundary between the stage CLI and the GitHub Actions workflow."""

import json
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

import pytest
import yaml

from tests.support.worker_result_support import filtered_input_row
from workflow_pipeline.pipeline_run import commands as pipeline_commands
from workflow_pipeline.pipeline_run.commands import build_parser
from workflow_pipeline.prepare import run_writer
from workflow_pipeline.prepare import config as prepare_config
from workflow_pipeline.prepare import pipeline_config, prepare_to_aggregate_manifest
from workflow_pipeline.prepare.pipeline_config import PipelineConfigLoader, SourceOverrideConfig
from workflow_pipeline.worker import assignment_manifest, handoff_identity, routing
from workflow_pipeline.worker.config import WorkerRuntimeConfig
from workflow_pipeline.worker.worker_to_aggregate_manifest import InputDomainResultRow


def test_stage_cli_exposes_stage_commands(capsys: pytest.CaptureFixture[str]) -> None:
    """Check the advertised stage commands and their long options."""
    parser = build_parser()
    help_text = parser.format_help()
    metavar = re.search(r"\{([^}]+)\}", help_text)
    assert metavar is not None
    stage_options = {
        "prepare": {
            "--config", "--prepare-to-aggregate-handoff",
            "--prepare-to-worker-handoffs-dir", "--worker-count",
        },
        "worker": {
            "--prepare-to-worker-handoff", "--worker-to-aggregate-handoff", "--worker-cache",
            "--log-level", "--max-runtime-seconds",
        },
        "aggregate": {
            "--prepare-to-aggregate-handoff", "--worker-handoffs-dir", "--publish-output-dir",
            "--merged-worker-cache-path", "--log-level",
        },
    }
    assert set(metavar[1].split(",")) == stage_options.keys()
    for command, options in stage_options.items():
        with pytest.raises(SystemExit) as exit_info:
            parser.parse_args([command, "--help"])
        assert exit_info.value.code == 0
        usage = capsys.readouterr().out.partition("\n\n")[0]
        assert set(re.findall(r"--[\w-]+", usage)) == options, command


@pytest.mark.parametrize(("command", "retired"), [
    ("prepare", ("--run-id", "1")),
    ("prepare", ("--run-attempt", "1")),
    ("prepare", ("--assignments-dir", "assignments")),
    ("prepare", ("--worker-ids-json", '["worker-01"]')),
    ("worker", ("--assignment", "assigned.json")),
    ("worker", ("--work-dir", "scratch")),
    ("worker", ("--baseline-cache", "baseline.sqlite3")),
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
    """Verify stage CLI rejects retired arguments."""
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
    """Verify workflow keeps stage commands at their entry point."""
    workflow = project_root / ".github/workflows/_run-pipeline.yml"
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
    """Verify source identity rules live with prepare."""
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
    """Verify prepare config and handoffs use the shared namespace rule."""
    pattern = handoff_identity.CONFIG_NAMESPACE_PATTERN
    assert pipeline_config.CONFIG_NAMESPACE_PATTERN is pattern
    assert prepare_to_aggregate_manifest.CONFIG_NAMESPACE_PATTERN is pattern
    assert assignment_manifest.CONFIG_NAMESPACE_PATTERN is pattern


def test_prepare_owns_config_loading_for_the_run() -> None:
    """Verify prepare owns config loading for the run."""
    assert run_writer.PipelineConfigLoader is pipeline_config.PipelineConfigLoader
    assert not hasattr(pipeline_commands, "PipelineConfigLoader")


def test_worker_owns_nonterminal_transitions() -> None:
    """Verify worker owns nonterminal transitions."""
    assert routing.StageRouteTransition.__module__ == routing.__name__
    assert routing.stage_transition.__module__ == routing.__name__


def _assert_route_code_matches(actual: str, expected: str) -> None:
    assert type(actual) is type(expected)
    assert actual == expected


def test_worker_owns_terminal_transitions_with_plain_string_codes() -> None:
    """Verify worker owns terminal transitions with plain string codes."""
    transition = routing.HostResolutionRoutingPolicy().skipped()
    assert type(transition).__module__ == routing.__name__
    _assert_route_code_matches(transition.route_code, "host_resolution_to_filtered_skipped")


def test_worker_result_validates_and_serializes_a_plain_string_route_code() -> None:
    """Verify worker result validates and serializes a plain string route code."""
    payload = filtered_input_row()
    row = InputDomainResultRow.model_validate(payload)
    _assert_route_code_matches(row.route_code, "host_resolution_to_filtered_skipped")
    assert row.model_dump(mode="json") == payload


@pytest.mark.parametrize("profile", ["direct", "block", "block_easylist"])
def test_config_callers_supply_only_the_profile_path_and_worker_count(
    project_root: Path, profile: str,
) -> None:
    """Verify config callers supply only the profile path and worker count."""
    workflows = project_root / ".github/workflows"
    caller = yaml.safe_load((workflows / f"{profile}.yml").read_text())
    job = caller["jobs"]["run_pipeline"]
    assert job["uses"] == "./.github/workflows/_run-pipeline.yml"
    assert job["with"] == {"config_path": f"config/{profile}.yaml", "worker_count": 18}
    assert job["secrets"] == "inherit"
    assert not job.get("needs")
    reusable = yaml.safe_load((workflows / "_run-pipeline.yml").read_text())
    assert set(reusable[True]["workflow_call"]["inputs"]) == {
        "config_path", "worker_count", "worker_log_level", "aggregate_log_level",
    }


def test_block_runs_manually_or_after_direct_completion(
    project_root: Path,
) -> None:
    """Verify both Block triggers run the job with GitHub's default title."""
    workflows = project_root / ".github/workflows"
    direct = yaml.safe_load((workflows / "direct.yml").read_text())
    block = yaml.safe_load((workflows / "block.yml").read_text())
    assert direct[True] == {"schedule": [{"cron": "0 20 * * *"}], "workflow_dispatch": None}
    assert set(direct["jobs"]) == {"run_pipeline"}
    assert "if" not in direct["jobs"]["run_pipeline"]
    assert block[True] == {
        "workflow_dispatch": None,
        "workflow_run": {"workflows": [direct["name"]], "types": ["completed"]},
    }
    assert set(block["jobs"]) == {"run_pipeline"}
    assert direct["permissions"]["actions"] == "read"
    assert "if" not in block["jobs"]["run_pipeline"]
    assert "run-name" not in block


def test_block_easylist_runs_manually_or_after_block_completion(project_root: Path) -> None:
    """Give EasyList its own run after the plain Block run finishes."""
    workflows = project_root / ".github/workflows"
    block = yaml.safe_load((workflows / "block.yml").read_text())
    easylist = yaml.safe_load((workflows / "block_easylist.yml").read_text())
    assert easylist[True] == {
        "workflow_dispatch": None,
        "workflow_run": {"workflows": [block["name"]], "types": ["completed"]},
    }
    assert set(easylist["jobs"]) == {"run_pipeline"}
    assert "if" not in easylist["jobs"]["run_pipeline"]


def test_cleanup_runs_manually_or_after_block_easylist_completion(project_root: Path) -> None:
    """Verify Cleanup runs on manual dispatch and after the last Block profile."""
    workflows = project_root / ".github/workflows"
    easylist = yaml.safe_load((workflows / "block_easylist.yml").read_text())
    cleanup = yaml.safe_load((workflows / "pipeline-run-cleanup.yml").read_text())
    assert cleanup[True] == {
        "workflow_dispatch": None,
        "workflow_run": {"workflows": [easylist["name"]], "types": ["completed"]},
    }
    assert "run-name" not in cleanup
    assert "if" not in cleanup["jobs"]["cleanup"]


def test_pipeline_holds_one_queue_for_all_profiles_and_cache_cleanup(project_root: Path) -> None:
    """Verify pipeline holds one queue for all profiles and cache cleanup."""
    workflows = project_root / ".github/workflows"
    direct = yaml.safe_load((workflows / "direct.yml").read_text())
    block = yaml.safe_load((workflows / "block.yml").read_text())
    cleanup = yaml.safe_load((workflows / "pipeline-run-cleanup.yml").read_text())
    reusable = yaml.safe_load((workflows / "_run-pipeline.yml").read_text())
    easylist = yaml.safe_load((workflows / "block_easylist.yml").read_text())
    for caller in (direct, block, easylist, cleanup):
        assert caller["concurrency"] == {"group": "worker-cache", "queue": "max"}
        assert all("concurrency" not in job for job in caller["jobs"].values())
    assert "concurrency" not in reusable
    assert all("concurrency" not in job for job in reusable["jobs"].values())
    assert not (workflows / "pipeline.yml").exists()


@pytest.mark.parametrize(
    ("name", "manual_files"),
    [
        (
            "direct",
            {
                "manually_selected_for_filtered": (
                    "manual_inputs/manually_selected_for_filtered/direct.txt"
                ),
                "manually_excluded_from_sources": (
                    "manual_inputs/manually_excluded_from_sources/direct.txt"
                ),
                "manually_added": "manual_inputs/manually_added/direct.txt",
            },
        ),
        (
            "block",
            {
                "manually_excluded_from_sources": (
                    "manual_inputs/manually_excluded_from_sources/block.txt"
                ),
                "manually_added": "manual_inputs/manually_added/block.txt",
            },
        ),
        (
            "block_easylist",
            {
                "manually_excluded_from_sources": (
                    "manual_inputs/manually_excluded_from_sources/block.txt"
                ),
                "manually_added": "manual_inputs/manually_added/block.txt",
            },
        ),
    ],
)
def test_live_profiles_configure_manual_files_and_use_shared_processing_defaults(
    project_root: Path, name: str, manual_files: dict[str, str],
) -> None:
    """Verify live profiles configure manual files and use shared processing defaults."""
    path = project_root / "config" / f"{name}.yaml"
    profile = yaml.safe_load(path.read_text())
    assert profile["prepare"]["manual_inputs"] == manual_files
    assert "runtime" not in profile["worker"]
    effective = PipelineConfigLoader().load(path)
    assert effective["manual_inputs"] == manual_files
    assert all((project_root / file_path).is_file() for file_path in manual_files.values())
    assert effective["worker_runtime"] == WorkerRuntimeConfig().model_dump()
    assert {source["fetch"]["request_timeout"] for source in effective["sources"]} == {30.0}


@dataclass(frozen=True)
class _SettingsCase:
    worker_count: str
    override: str
    runtime: str
    expected: tuple[int, int] | str


@pytest.mark.parametrize(
    "case",
    [
        pytest.param(_SettingsCase("3", "2", "60", (2, 60)), id="repository-override"),
        pytest.param(_SettingsCase("3", " \t", "", (3, 19800)), id="blank-override"),
        pytest.param(_SettingsCase("20", "", "", (20, 19800)), id="worker-count-default"),
        pytest.param(_SettingsCase("1", "", "1", (1, 1)), id="minimum-settings"),
        pytest.param(
            _SettingsCase("10", "\u00a0+٠_٨\u00a0", "19_800", (8, 19800)),
            id="decimal-strings",
        ),
        pytest.param(_SettingsCase("21", "", "", "worker_count"), id="too-many-workers"),
        pytest.param(_SettingsCase("3.5", "", "", "worker_count"), id="fractional-worker-count"),
        pytest.param(_SettingsCase("0", "", "", "worker_count"), id="zero-workers"),
        pytest.param(
            _SettingsCase("3", "4", "", "PIPELINE_RUN_MAX_PARALLEL_WORKERS"),
            id="override-too-high",
        ),
        pytest.param(
            _SettingsCase("3", "0", "", "PIPELINE_RUN_MAX_PARALLEL_WORKERS"),
            id="zero-concurrency",
        ),
        pytest.param(
            _SettingsCase("3", "", "19801", "PIPELINE_MAX_RUNTIME_SECONDS"),
            id="runtime-too-high",
        ),
        pytest.param(
            _SettingsCase("3", "", "-1", "PIPELINE_MAX_RUNTIME_SECONDS"),
            id="negative-runtime",
        ),
        pytest.param(
            _SettingsCase("3", "", "18446744073709551617",
                          "PIPELINE_MAX_RUNTIME_SECONDS"),
            id="overflow",
        ),
    ],
)
def test_inline_settings_validation(
    project_root: Path, tmp_path: Path, case: _SettingsCase,
) -> None:
    """Verify inline settings validation."""
    workflow = project_root / ".github/workflows/_run-pipeline.yml"
    prepare = yaml.safe_load(workflow.read_text(encoding="utf-8"))["jobs"]["prepare_run"]
    step = next(step for step in prepare["steps"] if step.get("id") == "validate")
    assert step["shell"] == "bash"
    assert step["env"]["WORKER_COUNT"] == "${{ inputs.worker_count }}"
    assert "MAX_PARALLEL_WORKERS_DEFAULT" not in step["env"]
    output = tmp_path / "workflow-output"
    result = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", step["run"]],
        cwd=tmp_path,
        env={
            **os.environ,
            "WORKER_COUNT": case.worker_count,
            "LAST_WORKER_SLOT": step["env"]["LAST_WORKER_SLOT"],
            "PIPELINE_RUN_MAX_PARALLEL_WORKERS": case.override,
            "PIPELINE_MAX_RUNTIME_SECONDS": case.runtime,
            "PIPELINE_PUBLISH_TARGET_BRANCH": "",
            "GITHUB_OUTPUT": str(output),
            "GITHUB_SHA": "a" * 40,
        },
        capture_output=True, text=True, check=False,
    )
    log = (tmp_path / "validate-settings.log").read_text(encoding="utf-8")
    settings = (tmp_path / "settings.json").read_text(encoding="utf-8")
    if isinstance(case.expected, str):
        assert result.returncode != 0
        assert case.expected in log
        assert settings == ""
        assert not output.exists()
        return

    assert result.returncode == 0, (log, result.stderr)
    parallel_workers, runtime_budget = case.expected
    assert json.loads(settings) == {
        "worker_count": int(case.worker_count),
        "max_parallel_workers": parallel_workers,
        "worker_runtime_budget_seconds": runtime_budget,
    }
    outputs = dict(line.split("=", 1) for line in output.read_text(encoding="utf-8").splitlines())
    assert outputs == {
        "worker_count": case.worker_count,
        "max_parallel_workers": str(parallel_workers),
        "worker_runtime_budget_seconds": str(runtime_budget),
        "target_branch": "main",
        "source_sha": "a" * 40,
    }

def test_settings_validation_reads_the_last_upload_slot(project_root: Path, tmp_path: Path) -> None:
    """Verify settings validation reads the last upload slot."""
    workflow = project_root / ".github/workflows/_run-pipeline.yml"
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
