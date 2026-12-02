"""Focused prepare-side domain work and source parsing contracts."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

import pytest

from tests.support.handoff_test_support import (
    aggregate_fixture,
    check_fixture_handoffs,
    downstream_source,
    file_source_payloads,
    prepare_aggregate_handoff_path,
    simulate_handoff_download,
    write_prepared_handoffs,
)
from tests.support.public_suffix_test_support import fixture_public_suffix_snapshot
from workflow_pipeline.aggregate.output_merge import AggregateOutputMerger
from workflow_pipeline.prepare.pipeline_config import PipelineConfigLoader
from workflow_pipeline.prepare.batch_writer import PreparedBatchWriter
from workflow_pipeline.prepare.planner import PreparationPlanner
from workflow_pipeline.prepare.prepare_to_aggregate_manifest import (
    ManuallyAddedDomain,
    load_prepare_aggregate_manifest,
)
from workflow_pipeline.prepare.source_items import SourceItemHandoff
from workflow_pipeline.prepare.sources.parser import DomainListParser, InputFileFormat


def _config(
    tmp_path: Path,
    sources: list[dict[str, Any]],
    *,
    manual_inputs: dict[str, str] | None = None,
) -> dict[str, Any]:
    source_payloads = file_source_payloads(tmp_path, sources)

    payload: dict[str, Any] = {
        "aggregate": {
            "output": {
                "filtered": [{"path": "output/filtered/fixture.txt", "format": "plain"}],
                "review": "output/review/fixture.csv",
                "unactionable": "output/unactionable/fixture.txt",
            },
        },
        "sources": source_payloads,
    }
    if manual_inputs is not None:
        payload["prepare"] = {"manual_inputs": manual_inputs}
    return PipelineConfigLoader().load_payload(
        payload,
        config_namespace="fixture",
        config_path=tmp_path / "fixture.yaml",
    )


def test_explicit_adblock_domain_shaped_unanchored_pattern_has_no_target() -> None:
    """Only supported domain-anchored syntax creates a request-host association."""
    parsed = DomainListParser().parse_source_file(
        ["example.com\n", "||ads.example.net^\n"],
        forced_format=InputFileFormat.ADBLOCK,
    )

    assert parsed.file_format is InputFileFormat.ADBLOCK
    assert parsed.lines[0].parsed_item is not None
    assert isinstance(parsed.lines[0].parsed_item.targets, tuple)
    assert not parsed.lines[0].parsed_item.targets
    assert (
        parsed.lines[0].parsed_item.no_target_reason
        == "network_filter_is_not_host_anchored"
    )
    assert parsed.lines[1].parsed_item is not None
    assert [target.host for target in parsed.lines[1].parsed_item.targets] == [
        "ads.example.net"
    ]


def test_source_item_handoff_keeps_adblock_format_and_metadata_distinct(
    tmp_path: Path,
) -> None:
    """Keep detected format, request targets, no-target rules, and metadata separate."""
    config = _config(
        tmp_path,
        [
            {
                "id": "block",
                "content": (
                    "[Adblock Plus 2.0]\n"
                    "||ads.example.com^\n"
                    "example.net\n"
                ),
                "format": "adblock",
            }
        ],
    )

    prepared = PreparationPlanner(source_root=tmp_path).prepare_config(config)
    handoff = SourceItemHandoff.build(prepared_inputs=prepared)
    records_by_id = {record["item_id"]: record for record in handoff.item_records}

    assert handoff.index_payload["sources"][0]["input_format"] == "adblock"
    assert records_by_id["block:1"]["is_metadata"] is True
    assert records_by_id["block:1"]["no_target_reason"] == "format_metadata"
    assert records_by_id["block:2"]["target_associations"][0]["host"] == (
        "ads.example.com"
    )
    assert records_by_id["block:3"]["is_metadata"] is False
    assert records_by_id["block:3"]["no_target_reason"] == (
        "network_filter_is_not_host_anchored"
    )
    assert handoff.index_payload["adblock_metadata"] == [
        {"item_id": "block:1", "association_id": None}
    ]
    assert handoff.index_payload[
        "valid_source_items_without_extractable_registrable_domain"
    ] == [
        {
            "item_id": "block:3",
            "association_id": None,
            "reason": "network_filter_is_not_host_anchored",
        }
    ]


def test_valid_public_suffix_input_has_no_prepare_review_or_worker_route(
    tmp_path: Path,
) -> None:
    """A valid public-suffix target has no prepare review or terminal route."""
    config = _config(
        tmp_path,
        [{"id": "block", "content": "co.uk\n"}],
    )

    prepared = PreparationPlanner(source_root=tmp_path).prepare_config(config)

    assert isinstance(prepared.root_plans, dict) and not prepared.root_plans
    assert isinstance(prepared.sources.entries_by_source, dict)
    assert not prepared.sources.entries_by_source
    assert isinstance(prepared.preparation_terminal_rows, list)
    assert not prepared.preparation_terminal_rows


def test_unconfigured_manual_input_is_ignored_even_if_the_conventional_file_exists(
    tmp_path: Path,
) -> None:
    existing = tmp_path / "manual_inputs/manually_selected_for_filtered/fixture.txt"
    existing.parent.mkdir(parents=True)
    existing.write_text("unlisted.example.net\n", encoding="utf-8")
    config = _config(tmp_path, [{"id": "source", "content": "ads.example.com\n"}])

    prepared = PreparationPlanner(source_root=tmp_path).prepare_config(config)
    assert not prepared.preparation_terminal_rows


def test_unmatched_public_suffix_manual_addition_stays_in_aggregate_inputs(
    tmp_path: Path,
) -> None:
    """An unmatched no-root manual addition remains a separate aggregate record."""
    config = _config(
        tmp_path,
        [{"id": "block", "content": "! comment\n"}],
        manual_inputs={"manually_added": "operator-additions.list"},
    )
    manual_path = tmp_path / "operator-additions.list"
    manual_path.write_text("co.uk\n", encoding="utf-8")

    prepared = PreparationPlanner(source_root=tmp_path).prepare_config(config)
    batch = PreparedBatchWriter().from_prepared_inputs(
        prepared_inputs=prepared, worker_ids=[]
    )
    manual_domains = batch.prepare_aggregate_manifest.manually_added_domains

    assert manual_domains == [ManuallyAddedDomain(host="co.uk", registrable_domain=None)]
    assert isinstance(prepared.preparation_terminal_rows, list)
    assert not prepared.preparation_terminal_rows


def test_unmatched_manual_selection_remains_prepare_review(tmp_path: Path) -> None:
    """An unmatched manual selection remains a prepare-owned review row."""
    selection = "ops/selected.list"
    config = _config(
        tmp_path,
        [{"id": "block", "content": "! comment\n"}],
        manual_inputs={"manually_selected_for_filtered": selection},
    )
    manual_path = tmp_path / selection
    manual_path.parent.mkdir(parents=True)
    manual_path.write_text("manual.example.net\n", encoding="utf-8")

    prepared = PreparationPlanner(source_root=tmp_path).prepare_config(config)

    batch = PreparedBatchWriter().from_prepared_inputs(
        prepared_inputs=prepared, worker_ids=[]
    )
    assert [
        row["host"]
        for row in batch.prepare_aggregate_manifest.preparation_terminal_rows
    ] == ["manual.example.net"]
    assert [row["host"] for row in prepared.preparation_terminal_rows] == [
        "manual.example.net"
    ]
    assert prepared.preparation_terminal_rows[0]["source_input_label"] == selection
    state_root = tmp_path / "prepare"
    written = write_prepared_handoffs(PreparedBatchWriter(), batch, state_root=state_root)
    manifest_path = prepare_aggregate_handoff_path(state_root).as_posix()
    assert manifest_path in written
    payload = json.loads((state_root / manifest_path).read_text(encoding="utf-8"))
    assert payload == {
        "config_name": "fixture",
        "public_suffix_snapshot": fixture_public_suffix_snapshot(),
        "excluded_source_hosts": [],
        "output": config["output"],
        "preparation_terminal_rows": prepared.preparation_terminal_rows,
        "worker_ids": [],
        "source_metadata": batch.prepare_aggregate_manifest.source_metadata,
        "source_records": batch.prepare_aggregate_manifest.source_records,
        "source_diagnostics": batch.prepare_aggregate_manifest.source_diagnostics,
        "manually_added_domains": [],

    }
    aggregate_root = tmp_path / "aggregate"
    upload = prepare_aggregate_handoff_path(state_root=state_root)
    target = prepare_aggregate_handoff_path(state_root=aggregate_root)
    assert simulate_handoff_download(upload, target.parent) == target
    persisted = load_prepare_aggregate_manifest(target)
    assert persisted == batch.prepare_aggregate_manifest


def test_matched_manual_addition_keeps_the_source_conversion(tmp_path: Path) -> None:
    """Matched manual addition keeps the source conversion."""
    host = "ads.example.com"
    rule = f"||{host}/path"
    config = _config(
        tmp_path, [{"id": "block", "format": "adblock", "content": f"{rule}\n"}],
        manual_inputs={"manually_added": "operator-additions.list"},
    )
    addition = tmp_path / "operator-additions.list"
    addition.write_text(f"{host}\n", encoding="utf-8")
    inputs = PreparationPlanner(source_root=tmp_path).prepare_config(config)
    batch = PreparedBatchWriter().from_prepared_inputs(
        prepared_inputs=inputs, worker_ids=["worker-1"]
    )
    root = batch.worker_manifests[0].manifest.prepared_metadata.delegation_roots["example.com"]
    assert list(root.input_domains) == [host]
    assert root.input_domains[host].manual_routing.manually_added is True
    assert isinstance(batch.prepare_aggregate_manifest.manually_added_domains, list)
    assert not batch.prepare_aggregate_manifest.manually_added_domains

    merger = AggregateOutputMerger()
    routes = {host: "filtered"}
    assert not merger.eligible_manual_hosts(
        batch.prepare_aggregate_manifest.manually_added_domains, routes
    )
    eligible = merger.eligible_source_items(batch.prepare_aggregate_manifest.replay_sources(), routes)
    for output_format, expected in (
        ("plain", b""), ("hosts", b""), ("adblock", f"{rule}\n".encode())
    ):
        destination = tmp_path / output_format
        merger.write_filtered_source_items(eligible, [], (destination, output_format))
        assert destination.read_bytes() == expected


def test_delegation_profile_conflict_is_checked_before_host_dedup(
    tmp_path: Path,
) -> None:
    """Every non-excluded source association contributes to root profile checks."""
    config = _config(
        tmp_path,
        [
            {
                "id": "one",
                "content": "ads.example.com\n",
                "settings": {
                    "worker": {
                        "delegation": {"retry_attempts": 2},
                    },
                },
            },
            {
                "id": "two",
                "content": "ads.example.com\n",
                "settings": {
                    "worker": {
                        "delegation": {"retry_attempts": 3},
                    },
                },
            },
        ],
    )

    with pytest.raises(ValueError, match="different delegation DNS behavior"):
        PreparationPlanner(source_root=tmp_path).prepare_config(config)


def test_host_resolution_profile_conflict_is_checked_before_host_dedup(
    tmp_path: Path,
) -> None:
    """Repeated ordinary inputs must agree on effective enabled-stage settings."""
    config = _config(
        tmp_path,
        [
            {
                "id": "one",
                "content": "ads.example.com\n",
                "settings": {
                    "worker": {
                        "host_resolution": {"enabled": True, "timeout": 2.0},
                    },
                },
            },
            {
                "id": "two",
                "content": "ads.example.com\n",
                "settings": {
                    "worker": {
                        "host_resolution": {"enabled": True, "timeout": 4.0},
                    },
                },
            },
        ],
    )

    with pytest.raises(ValueError, match="host-resolution profile"):
        PreparationPlanner(source_root=tmp_path).prepare_config(config)


def test_manual_route_ignores_host_and_ip_profile_differences(tmp_path: Path) -> None:
    """Manual input flags bypass downstream host/IP profile conflict checks."""
    config = _config(
        tmp_path,
        [
            downstream_source("one", "ads.example.com", 2.0),
            downstream_source("two", "ads.example.com", 4.0),
        ],
        manual_inputs={"manually_selected_for_filtered": "selected.list"},
    )
    manual_path = tmp_path / "selected.list"
    manual_path.write_text("ads.example.com\n", encoding="utf-8")

    prepared = PreparationPlanner(source_root=tmp_path).prepare_config(config)

    ads_plan = prepared.root_plans["example.com"].input_domains["ads.example.com"]
    assert ads_plan.host_resolution_profile is None
    assert ads_plan.ip_location_profile is None


def test_manual_selection_and_exclusion_conflict_remains_rejected(
    tmp_path: Path,
) -> None:
    """Preserve the manual-input conflict across selection and exclusion files."""
    config = _config(
        tmp_path,
        [{"id": "block", "content": "ads.example.com\n"}],
        manual_inputs={
            "manually_selected_for_filtered": "selected.list",
            "manually_excluded_from_sources": "excluded.list",
        },
    )
    selected_path = tmp_path / "selected.list"
    excluded_path = tmp_path / "excluded.list"
    selected_path.write_text("shared.example.net\n", encoding="utf-8")
    excluded_path.write_text("shared.example.net\n", encoding="utf-8")

    with pytest.raises(ValueError, match="conflicts with manually excluded file"):
        PreparationPlanner(source_root=tmp_path).prepare_config(config)


@pytest.mark.parametrize(
    ("content", "retained_count"),
    [("[Adblock Plus 2.0]\n", 1), ("/example.*/\n", 1), ("||fake.invalid^\n", 0)],
)
def test_prepare_batch_gate_uses_retained_records(
    tmp_path: Path,
    content: str,
    retained_count: int,
) -> None:
    """Prepare batch gate uses retained records."""
    config = _config(
        tmp_path, [{"id": "block", "format": "adblock", "content": content}]
    )
    inputs = PreparationPlanner(source_root=tmp_path).prepare_config(config)
    assert isinstance(inputs.root_plans, dict) and not inputs.root_plans
    writer = PreparedBatchWriter()
    if not retained_count:
        with pytest.raises(ValueError, match="no input lines"):
            writer.from_prepared_inputs(
                prepared_inputs=inputs, worker_ids=[]
            )
        return
    batch = writer.from_prepared_inputs(
        prepared_inputs=inputs, worker_ids=[]
    )
    assert batch.prepare_aggregate_manifest.replay_sources().retained_line_count == retained_count


@pytest.mark.parametrize("with_manual_review", [False, True])
def test_prepare_only_batch_publishes_native_records_and_terminal_review(
    tmp_path: Path,
    with_manual_review: bool,
) -> None:
    """Prepare only batch publishes native records and terminal review."""
    manual_inputs = (
        {"manually_selected_for_filtered": "selected.list"} if with_manual_review else None
    )
    config = _config(
        tmp_path, [{"id": "block", "format": "adblock", "content": "/example.*/\n"}],
        manual_inputs=manual_inputs,
    )
    config["output"]["filtered"].append(
        {"path": "output/filtered/native.txt", "format": "adblock"}
    )
    if with_manual_review:
        (tmp_path / "selected.list").write_text("manual.example.net\n", encoding="utf-8")
    prepare_root = tmp_path / "prepare"
    _write_prepare_only_batch(tmp_path, prepare_root, config)
    aggregate_root = tmp_path / "aggregate"
    upload = prepare_aggregate_handoff_path(state_root=prepare_root)
    target = prepare_aggregate_handoff_path(state_root=aggregate_root)
    assert simulate_handoff_download(upload, target.parent) == target

    output_root = tmp_path / "rendered"
    outcome = aggregate_fixture(
        state_root=aggregate_root, output_root=output_root,
    )

    assert outcome["state"] == "aggregated"
    assert (output_root / "output/filtered/fixture.txt").read_bytes() == b""
    assert (output_root / "output/filtered/native.txt").read_bytes() == b"/example.*/\n"
    assert outcome["final_output_paths"]["review"] == "output/review/fixture.csv"
    review = output_root / outcome["final_output_paths"]["review"]
    if with_manual_review:
        with review.open(encoding="utf-8", newline="") as handle:
            rows = list(csv.DictReader(handle))
        assert [row["host"] for row in rows] == ["manual.example.net"]
        assert "source_id" not in rows[0]
        assert rows[0]["host_resolution_status"] == "skipped"
    else:
        assert not review.exists()


def _write_prepare_only_batch(
    source_root: Path, prepare_root: Path, config: dict[str, Any]
) -> None:
    writer = PreparedBatchWriter()
    prepared = writer.from_prepared_inputs(
        prepared_inputs=PreparationPlanner(source_root=source_root).prepare_config(config),
        worker_ids=[],
    )
    write_prepared_handoffs(writer, prepared, state_root=prepare_root)


def test_aggregate_readiness_checks_standalone_manual_domain(tmp_path: Path) -> None:
    """Aggregate readiness checks standalone manual domain."""
    config = _config(
        tmp_path, [{"id": "block", "format": "adblock", "content": "/example.*/\n"}]
    )
    writer = PreparedBatchWriter()
    batch = writer.from_prepared_inputs(
        prepared_inputs=PreparationPlanner(source_root=tmp_path).prepare_config(config),
        worker_ids=[],
    )
    write_prepared_handoffs(writer, batch, state_root=tmp_path)
    path = prepare_aggregate_handoff_path(state_root=tmp_path)
    document = json.loads(path.read_text(encoding="utf-8"))
    document["manually_added_domains"] = [{"host": "example.com", "registrable_domain": None}]
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(ValueError, match="invalid standalone manual addition"):
        check_fixture_handoffs(tmp_path)[0]
