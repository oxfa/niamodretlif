"""Regression coverage for producer-supplied long review fields."""

from __future__ import annotations

import csv
from pathlib import Path

from tests.support.handoff_test_support import (
    prepare_aggregate_handoff_path,
    write_prepared_handoffs,
)
from workflow_pipeline.aggregate.review import (
    ReviewRowProjector,
    write_projected_review_rows,
)
from workflow_pipeline.prepare.run_writer import PreparedRunWriter
from workflow_pipeline.prepare.config import InputConfig
from workflow_pipeline.prepare.pipeline_config import PipelineConfigLoader
from workflow_pipeline.prepare.planner import PreparationPlanner
from workflow_pipeline.prepare.prepare_to_aggregate_manifest import load_prepare_aggregate_manifest


def test_public_suffix_item_preserves_provenance_without_review(
    tmp_path: Path, project_root: Path,
) -> None:
    """A valid public-suffix-only target keeps provenance without a review row."""
    original_limit = csv.field_size_limit()
    try:
        csv.field_size_limit(131072)
        label = "x" * 131073
        source = tmp_path / "source.txt"
        source.write_text("com\n", encoding="utf-8")
        config = PipelineConfigLoader().load(project_root / "config/block.yaml")
        config["sources"] = config["sources"][:1]
        config["sources"][0]["input"] = InputConfig(
            type="file", location=str(source), format="plain", label=label
        ).model_dump()
        prepared = PreparationPlanner(source_root=project_root).prepare_config(config)
        writer = PreparedRunWriter()
        prepared_run = writer.from_prepared_inputs(
            prepared_inputs=prepared, worker_ids=["worker-1"]
        )
        write_prepared_handoffs(writer, prepared_run, state_root=tmp_path)
        result = load_prepare_aggregate_manifest(
            prepare_aggregate_handoff_path(state_root=tmp_path),
        )
        assert result.preparation_terminal_rows == []

        source_items = result.replay_sources()
        assert source_items.index_payload["sources"][0]["source_label"] == label
        assert source_items.item_records[0]["source_label"] == label
        assert source_items.index_payload[
            "valid_source_items_without_extractable_registrable_domain"
        ] == [
            {
                "item_id": "block:1",
                "association_id": "block:1:target:1",
                "reason": "public_suffix_only",
            }
        ]
    finally:
        csv.field_size_limit(original_limit)


def test_final_review_preserves_long_reason(tmp_path: Path) -> None:
    """Verify final review preserves long reason."""
    value = "x" * 200_000
    row = ReviewRowProjector().project({
        "host": "ads.example.com", "registrable_domain": "example.com",
        "route_code": "host_resolution_to_review_servfail",
        "host_resolution_status": "servfail", "host_resolution_reason": value,
    })
    path = tmp_path / "review.csv"
    write_projected_review_rows(path, [row])
    assert row["review_reason"] == value
    assert ('"' + value + '"').encode() in path.read_bytes()
