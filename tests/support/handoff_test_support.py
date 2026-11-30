"""Create a prepared batch with real source and output fixtures."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from tests.support import PROJECT_ROOT

from workflow_pipeline.paths import PathLayout
from workflow_pipeline.pipeline_run.handoffs import (
    HandoffRequest, restore_handoff, stage_handoff, stage_worker_inputs, validate_worker_inputs,
)
from workflow_pipeline.prepare.batch_writer import PreparedBatch, PreparedBatchWriter
from workflow_pipeline.pipeline_run.config import PipelineConfigLoader
from workflow_pipeline.prepare.models import PreparedInputSet, PreparedSources
from workflow_pipeline.prepare.planner import PreparationPlanner
from workflow_pipeline.prepare.sources.jobs import SourceJob
from workflow_pipeline.prepare.sources.parser import DomainListParser, ParsedSourceFile

BATCH = "batch-123-attempt-1"
WORKER = "worker-1"


def write_prepared_batch(
    prepare_root: Path, *, config_name: str, worker_ids: list[str]
) -> PreparedBatch:
    """Write preparation output for a local source and its Worker assignments."""
    config = PipelineConfigLoader().load(
        PROJECT_ROOT / "config" / f"{config_name}.yaml"
    )
    source_config = config["sources"][0]
    source = SourceJob(
        source_id=source_config["id"],
        input_label="local fixture",
        output_stem=config_name,
        lines=[
            "||ads.example.com^\n",
            "||bad.example.net^\n",
            "||co.uk^\n",
            "/example.*/\n",
        ],
        config=source_config,
    )
    parser = DomainListParser()
    parsed_source_file = parser.parse_source_file(
        source.lines,
        source_name=source.input_label,
        forced_format=source_config["input"]["format"],
    )
    source_entries = list(parser.entries_from_parsed_source_file(parsed_source_file))
    source_jobs_by_id = {source.source_id: source}
    entries_by_host = {entry.host: entry for entry in source_entries}
    root_plans = PreparationPlanner(source_root=PROJECT_ROOT).plan_roots(
        entries_by_host=entries_by_host,
        source_ids_by_host={
            entry.host: {source.source_id} for entry in source_entries
        },
        manual_routing_by_host={},
        source_jobs_by_id=source_jobs_by_id,
    )
    prepared_inputs = PreparedInputSet(
        config=config,
        sources=PreparedSources(
            jobs_by_id=source_jobs_by_id,
            parsed_entry_count=len(source_entries),
            entries_by_source={source.source_id: source_entries},
            parsed_files={source.source_id: parsed_source_file},
        ),
        manual_routing_by_host={},
        root_plans=root_plans,
        preparation_terminal_rows=[],
    )
    writer = PreparedBatchWriter()
    prepared = writer.from_prepared_inputs(
        prepared_inputs=prepared_inputs, worker_ids=worker_ids, batch_id=BATCH
    )
    writer.write(prepared, state_root=prepare_root)
    return prepared


def assert_json_artifacts_match_declared_members(
    root: Path, declared_members: set[Path]
) -> None:
    """Check that JSON artifacts follow the declared handoff archive layout."""
    actual = {
        path.relative_to(root)
        for path in root.rglob("*")
        if path.is_file() and path.suffix in {".json", ".jsonl"}
    }
    expected = {
        path for path in declared_members if path.suffix in {".json", ".jsonl"}
    }
    assert actual == expected


def prepare_and_restore(tmp_path: Path) -> None:
    """Write and stage actual preparation outputs."""
    prepare_root = tmp_path / "prepare"
    worker_root = tmp_path / "worker"
    aggregate_root = tmp_path / "aggregate"
    write_prepared_batch(prepare_root, config_name="block", worker_ids=[WORKER])

    worker_staging = tmp_path / "worker-stage"
    worker_ids = json.dumps([WORKER])
    stage_worker_inputs(
        state_root=prepare_root,
        batch_id=BATCH,
        worker_ids_json=worker_ids,
        destination=worker_staging,
    )
    worker_members = PathLayout(prepare_root).prepare_to_worker.members(
        batch_id=BATCH, worker_id=WORKER
    )
    assert_json_artifacts_match_declared_members(
        worker_staging,
        {Path(WORKER) / member.archive_path for member in worker_members},
    )
    validate_worker_inputs(
        state_root=prepare_root,
        batch_id=BATCH,
        worker_ids_json=worker_ids,
        destination=worker_staging,
    )
    aggregate_staging = tmp_path / "aggregate-stage"
    aggregate_request = HandoffRequest(
        "prepare-aggregate", BATCH, require_runtime=True, config_name="block"
    )
    stage_handoff(
        state_root=prepare_root,
        destination=aggregate_staging,
        request=aggregate_request,
    )
    aggregate_members = PathLayout(prepare_root).prepare_to_aggregator.members(
        batch_id=BATCH
    )
    assert_json_artifacts_match_declared_members(
        aggregate_staging, {member.archive_path for member in aggregate_members}
    )
    restore_handoff(
        state_root=worker_root,
        source=worker_staging / WORKER,
        request=HandoffRequest(
            "prepare-worker", BATCH, worker_id=WORKER, config_name="block"
        ),
    )
    restore_handoff(
        state_root=aggregate_root, source=aggregate_staging, request=aggregate_request
    )



def empty_source_item_index(batch_id: str) -> dict[str, Any]:
    """Build the index for a source corpus without records or configured sources."""
    return {
        "batch_id": batch_id,
        "sources": [],
        "valid_source_items_by_input_domain": {},
        "valid_source_items_without_extractable_registrable_domain": [],
        "adblock_metadata": [],
    }


def prepared_source_fixture(
    config: dict[str, Any],
    sources: PreparedSources,
    *,
    excluded_hosts: set[str] | None = None,
) -> PreparedInputSet:
    """Build parsed source inputs without assigned workers or manual rows."""
    return PreparedInputSet(
        config=config,
        sources=sources,
        manual_routing_by_host={},
        root_plans={},
        preparation_terminal_rows=[],
        excluded_source_hosts=excluded_hosts if excluded_hosts is not None else set(),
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
