"""Create a prepared run with real source and output fixtures."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from tests.support import PROJECT_ROOT
from tests.support.public_suffix_test_support import fixture_public_suffix_snapshot
from tests.support.runtime_stage_support import runtime_stage_settings
from workflow_pipeline.aggregate.readiness import check_aggregate_readiness, VerifiedAggregateInputs
from workflow_pipeline.aggregate.runner import AggregateRunner
from workflow_pipeline.prepare.run_writer import PreparedRun, PreparedRunWriter
from workflow_pipeline.prepare.models import PreparedInputSet, PreparedManualInputs, PreparedSources
from workflow_pipeline.prepare.pipeline_config import PipelineConfigLoader
from workflow_pipeline.prepare.planner import PreparationPlanner
from workflow_pipeline.worker.public_suffix import current_public_suffix_snapshot
from workflow_pipeline.worker.assignment_manifest import (
    WorkerRuntimeStageConcurrencyAdaptiveSpec,
    prepare_worker_handoff_name,
)
from workflow_pipeline.prepare.sources.jobs import SourceJob
from workflow_pipeline.prepare.sources.parser import DomainListParser, ParsedSourceFile
from workflow_pipeline.worker.runtime.runner import WorkerRunRequest, run_worker
from workflow_pipeline.worker.worker_to_aggregate_manifest import worker_aggregate_handoff_name

WORKER = "worker-1"


def prepare_aggregate_handoff_path(state_root: Path) -> Path:
    """Return the Prepare-to-Aggregate fixture path."""
    return state_root / "handoffs" / "prepare-to-aggregate.json"


def prepare_worker_handoff_path(*, state_root: Path, worker_id: str) -> Path:
    """Return the Worker assignment fixture path."""
    return state_root / "handoffs" / prepare_worker_handoff_name(worker_id)


def worker_aggregate_handoff_path(*, state_root: Path, worker_id: str) -> Path:
    """Return the Worker result fixture path."""
    return state_root / "handoffs" / worker_aggregate_handoff_name(worker_id)


def worker_cache_path(state_root: Path, *, worker_id: str) -> Path:
    """Return the SQLite cache path for the fixture Worker."""
    return state_root / "scratch" / worker_id / "worker-cache.sqlite3"


def write_prepared_handoffs(
    writer: PreparedRunWriter, prepared: PreparedRun, *, state_root: Path,
) -> list[str]:
    """Publish prepared fixture handoffs to the given state directory."""
    handoff = prepare_aggregate_handoff_path(state_root)
    return writer.write(prepared, handoff_output=handoff, assignments_dir=handoff.parent)


def check_fixture_handoffs(
    state_root: Path,
) -> tuple[dict[str, Any], VerifiedAggregateInputs | None]:
    """Evaluate Aggregate readiness for the fixture state."""
    handoff = prepare_aggregate_handoff_path(state_root)
    return check_aggregate_readiness(
        prepare_path=handoff, worker_handoffs_dir=handoff.parent,
    )


def aggregate_fixture(
    *, state_root: Path, output_root: Path,
) -> dict[str, Any]:
    """Run Aggregate with the chosen fixture state and output root."""
    handoff = prepare_aggregate_handoff_path(state_root)
    return AggregateRunner().run(
        prepare_handoff=handoff, worker_handoffs_dir=handoff.parent, output_root=output_root,
        cache_output=state_root / "worker-cache-merged.sqlite3",
    )


def run_fixture_worker(
    *, worker_id: str, state_root: Path,
    max_runtime_seconds: float | None = None,
) -> dict[str, Any]:
    """Run a fixture Worker through its assignment and terminal handoff."""
    return run_worker(WorkerRunRequest(
        assignment=prepare_worker_handoff_path(state_root=state_root, worker_id=worker_id),
        result_output=worker_aggregate_handoff_path(state_root=state_root, worker_id=worker_id),
        worker_cache=worker_cache_path(state_root, worker_id=worker_id),
        max_runtime_seconds=max_runtime_seconds,
    ))


def _handoff_fixture_source(config_name: str, source_config: dict[str, Any]) -> SourceJob:
    """Build the fixture input using the configured source format."""
    input_format = source_config["input"]["format"]
    if input_format == "plain":
        lines = ["ads.example.com\n", "bad.example.net\n", "co.uk\n"]
    else:
        lines = [
            "||ads.example.com^\n",
            "||bad.example.net^\n",
            "||co.uk^\n",
            "/example.*/\n",
        ]
    return SourceJob(
        source_id=source_config["id"],
        input_label="local fixture",
        output_stem=config_name,
        lines=lines,
        config=source_config,
    )


def write_prepared_run(
    prepare_root: Path, *, config_name: str, worker_ids: list[str]
) -> PreparedRun:
    """Write preparation output for a local source and its Worker assignments."""
    config = PipelineConfigLoader().load(
        PROJECT_ROOT / "config" / f"{config_name}.yaml"
    )
    source = _handoff_fixture_source(config_name, config["sources"][0])
    parser = DomainListParser()
    parsed_source_file = parser.parse_source_file(
        source.lines,
        source_name=source.input_label,
        forced_format=source.config["input"]["format"],
    )
    source_entries = list(parser.entries_from_parsed_source_file(parsed_source_file))
    source_jobs_by_id = {source.source_id: source}
    entries_by_host = {entry.host: entry for entry in source_entries}
    planner = PreparationPlanner(source_root=PROJECT_ROOT)
    registrable_domain_plans = planner.plan_registrable_domains(
        entries_by_host=entries_by_host,
        source_ids_by_host={
            entry.host: {source.source_id} for entry in source_entries
        },
        manual_routing_by_host={},
        source_jobs_by_id=source_jobs_by_id,
    )
    prepared_inputs = PreparedInputSet(
        public_suffix_snapshot=current_public_suffix_snapshot(),
        config=config,
        sources=PreparedSources(
            jobs_by_id=source_jobs_by_id,
            parsed_entry_count=len(source_entries),
            entries_by_source={source.source_id: source_entries},
            parsed_files={source.source_id: parsed_source_file},
        ),
        manual_routing_by_host={},
        registrable_domain_plans=registrable_domain_plans,
        preparation_terminal_rows=[],
    )
    writer = PreparedRunWriter()
    prepared = writer.from_prepared_inputs(
        prepared_inputs=prepared_inputs, worker_ids=worker_ids
    )
    write_prepared_handoffs(writer, prepared, state_root=prepare_root)
    return prepared


def simulate_handoff_download(upload: Path, destination: Path) -> Path:
    """Materialize the single uploaded file at the download destination."""
    destination.mkdir(parents=True, exist_ok=True)
    member = destination / upload.name
    member.write_bytes(upload.read_bytes())
    return member


def prepare_and_download(tmp_path: Path, *, config_name: str = "block") -> None:
    """Download actual Prepare outputs into separate Worker and Aggregate handoff directories."""
    prepare_root = tmp_path / "prepare"
    worker_root = tmp_path / "worker"
    aggregate_root = tmp_path / "aggregate"
    write_prepared_run(prepare_root, config_name=config_name, worker_ids=[WORKER])

    assignment = prepare_worker_handoff_path(
        state_root=prepare_root, worker_id=WORKER,
    )
    assignment_target = prepare_worker_handoff_path(
        state_root=worker_root, worker_id=WORKER,
    )
    simulate_handoff_download(assignment, assignment_target.parent)
    preparation = prepare_aggregate_handoff_path(state_root=prepare_root)
    preparation_target = prepare_aggregate_handoff_path(state_root=aggregate_root)
    simulate_handoff_download(preparation, preparation_target.parent)


def write_prepare_aggregate_fixture(state_root: Path) -> None:
    """Write a minimal valid Prepare-to-Aggregate JSON handoff."""
    path = prepare_aggregate_handoff_path(state_root=state_root)
    payload = {
        "config_name": "block",
        "public_suffix_snapshot": fixture_public_suffix_snapshot(),
        "excluded_source_hosts": [],
        "preparation_terminal_rows": [],
        "worker_ids": [], "manually_added_domains": [],
        "source_metadata": [], "source_records": [], "source_diagnostics": [],
        "output": {
            "filtered": [
                {"path": "output/filtered/block.txt", "format": "plain"}
            ],
            "unactionable": "output/unactionable/block.txt",
            "review": "output/review/block.csv",
        },
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")


def write_prepare_worker_fixture(
    state_root: Path, *, worker_id: str
) -> None:
    """Write a minimal Prepare-to-Worker JSON handoff with a known config name."""
    path = prepare_worker_handoff_path(worker_id=worker_id, state_root=state_root)
    payload = {
        "worker_id": worker_id,
        "config_name": "block",
        "public_suffix_snapshot": fixture_public_suffix_snapshot(),
        "runtime_spec": {"runtime": runtime_stage_settings(
            WorkerRuntimeStageConcurrencyAdaptiveSpec().model_dump(mode="json")
        )},
        "prepared_metadata": {
            "profiles": {"delegation": [], "host_resolution": [], "ip_location": []},
            "registrable_domains": {},
        },
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")


def prepared_source_fixture(
    config: dict[str, Any],
    sources: PreparedSources,
    *,
    excluded_hosts: set[str] | None = None,
) -> PreparedInputSet:
    """Build parsed source inputs without assigned workers or manual rows."""
    return PreparedInputSet(
        public_suffix_snapshot=current_public_suffix_snapshot(),
        config=config,
        sources=sources,
        manual_routing_by_host={},
        registrable_domain_plans={},
        preparation_terminal_rows=[],
        manual_inputs=PreparedManualInputs(excluded_hosts=excluded_hosts or set()),
    )


def parsed_source_fixture(job: SourceJob, parsed: ParsedSourceFile) -> PreparedSources:
    """Build a source fixture containing one parsed job with one entry."""
    return PreparedSources(
        jobs_by_id={job.source_id: job},
        parsed_entry_count=1,
        parsed_files={job.source_id: parsed},
    )


def file_source_payloads(root: Path, sources: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Write each fixture source and return its file input configuration."""
    payloads: list[dict[str, Any]] = []
    for source in sources:
        source_path = root / f"{source['id']}.txt"
        source_path.write_text(source["content"], encoding="utf-8")
        attributes = {
            key: value for key, value in source.items() if key not in {"content", "format"}
        }
        payloads.append(
            {
                **attributes,
                "input": {
                    "type": "file",
                    "location": str(source_path),
                    "format": source.get("format", "plain"),
                },
            }
        )
    return payloads


def downstream_source(source_id: str, host: str, timeout: float) -> dict[str, Any]:
    """Configure a source with distinct host-resolution and IP-location profiles."""
    return {
        "id": source_id,
        "content": f"{host}\n",
        "settings": {
            "worker": {
                "host_resolution": {"enabled": True, "timeout": timeout},
                "ip_location": {"enabled": True, "timeout": timeout},
            },
        },
    }


def overlapping_worker_source(source_id: str, **worker_settings: Any) -> dict[str, Any]:
    """Make a source that shares one domain with other worker-profile fixtures."""
    return {
        "id": source_id,
        "content": "ads.example.com\n",
        "settings": {"worker": worker_settings},
    }
