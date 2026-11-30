"""Regression coverage for producer-supplied long review fields."""

from __future__ import annotations

import csv
import hashlib
import io
import zipfile
from pathlib import Path

import yaml

from tests.support.worker_result_support import successful_worker_status

from workflow_pipeline.paths import PathLayout
from workflow_pipeline.pipeline_run.artifact_correlation import validate_archive
from workflow_pipeline.prepare.batch_writer import PreparedBatchWriter
from workflow_pipeline.prepare.config.loader import PipelineConfigLoader
from workflow_pipeline.prepare.config.models import InputConfig
from workflow_pipeline.prepare.planner import PreparationPlanner
from workflow_pipeline.prepare.prepare_to_aggregate_manifest import (
    load_prepare_aggregate_manifest_for_batch,
)
from workflow_pipeline.prepare.source_items import SourceItemHandoff
from workflow_pipeline.worker.output.rows import REVIEW_OUTPUT_COLUMNS
from workflow_pipeline.worker.worker_to_aggregate_manifest import _read_review_rows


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
        config["domain_processing"]["sources"] = config["domain_processing"]["sources"][:1]
        config["domain_processing"]["sources"][0]["input"] = InputConfig(
            type="file", location=str(source), format="plain", label=label
        ).model_dump()
        prepared = PreparationPlanner(source_root=project_root).prepare_config(config)
        writer = PreparedBatchWriter()
        batch = writer.from_prepared_inputs(
            prepared_inputs=prepared, worker_ids=["worker-1"], batch_id="batch"
        )
        writer.write(batch, state_root=tmp_path)
        result = load_prepare_aggregate_manifest_for_batch(
            batch_id="batch", state_root=tmp_path
        )
        assert result.preparation_terminal_rows == []

        paths = PathLayout(tmp_path).workflow_state
        source_items = SourceItemHandoff.load(
            batch_id="batch",
            items_path=paths.batch_source_items_path(batch_id="batch"),
            index_path=paths.batch_source_item_index_path(batch_id="batch"),
            diagnostics_path=paths.batch_source_item_diagnostics_path(
                batch_id="batch"
            ),
        )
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


def test_worker_review_accepts_long_input_domain_reason(tmp_path: Path) -> None:
    """Worker review reading accepts a long source-blind reason field."""
    original_limit = csv.field_size_limit()
    try:
        csv.field_size_limit(131072)
        reason = "x" * 131073
        review = tmp_path / "review.csv"
        with review.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=REVIEW_OUTPUT_COLUMNS)
            writer.writeheader()
            writer.writerow({"host": "example.com", "review_reason": reason})
        assert _read_review_rows(review)[0]["review_reason"] == reason
    finally:
        csv.field_size_limit(original_limit)


def test_worker_archive_accepts_long_source_blind_review_field() -> None:
    """Archive validation accepts producer-sized source-blind review fields."""
    original_limit = csv.field_size_limit()
    try:
        csv.field_size_limit(131072)
        reason = "x" * 131073
        review = io.StringIO(newline="")
        writer = csv.DictWriter(review, fieldnames=REVIEW_OUTPUT_COLUMNS)
        writer.writeheader()
        writer.writerow({"host": "example.com", "review_reason": reason})
        paths = PathLayout(Path(".")).workflow_state
        state = {
            "batch_id": "batch",
            "worker_id": "worker-1",
            "handoff_finalized": True,
            "cache_present": False,
            "cache_sha256": None,
        }
        members = {
            paths.worker_aggregate_manifest_path(
                batch_id="batch", worker_id="worker-1"
            ): yaml.safe_dump(state),
            paths.worker_handoff_unactionable_path(
                batch_id="batch", worker_id="worker-1"
            ): "",
            paths.worker_handoff_review_path(
                batch_id="batch", worker_id="worker-1"
            ): review.getvalue(),
            paths.worker_handoff_domain_results_path(
                batch_id="batch", worker_id="worker-1"
            ): '{"input_domain_results":[],"registrable_domain_results":[]}\n',
            paths.worker_status_path(batch_id="batch", worker_id="worker-1"): yaml.safe_dump(
                successful_worker_status("batch", "worker-1")
            ),
        }
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            for path, content in members.items():
                archive.writestr(path.as_posix(), content)
        payload = stream.getvalue()
        digest = f"sha256:{hashlib.sha256(payload).hexdigest()}"
        assert validate_archive(payload, digest, "batch", "worker-1")
    finally:
        csv.field_size_limit(original_limit)
