"""Build and render source corpus fixtures for filtered output tests."""

from __future__ import annotations
from collections.abc import Sequence
from pathlib import Path

from tests.support.handoff_test_support import prepared_source_fixture

from workflow_pipeline.aggregate.output_merge import AggregateOutputMerger
from workflow_pipeline.prepare.models import PreparedSources
from workflow_pipeline.prepare.prepare_to_aggregate_manifest import ManuallyAddedDomain
from workflow_pipeline.prepare.source_items import SourceItemHandoff
from workflow_pipeline.prepare.sources.jobs import SourceJob
from workflow_pipeline.prepare.sources.parser import DomainListParser


def source_item_handoff(
    lines: Sequence[str],
    *,
    file_format: str,
    excluded_hosts: set[str] | None = None,
    supply_parsed_source_file: bool = True,
) -> SourceItemHandoff:
    """Build the same prepared item contract the aggregate runner consumes."""
    source_job = SourceJob(
        source_id="source",
        input_label="fixture",
        output_stem="source",
        lines=list(lines),
        config={"input": {"format": file_format}},
    )
    parsed_source_files = {}
    if supply_parsed_source_file:
        parser = DomainListParser()
        parsed_source_files[source_job.source_id] = parser.parse_source_file(
            lines,
            source_name=source_job.input_label,
            forced_format=None if file_format == "auto" else file_format,
        )
    prepared_inputs = prepared_source_fixture(
        config={},
        sources=PreparedSources(
            jobs_by_id={source_job.source_id: source_job},
            parsed_files=parsed_source_files,
        ),
        excluded_hosts=set(excluded_hosts or ()),
    )
    return SourceItemHandoff.build(
        batch_id="batch", prepared_inputs=prepared_inputs
    )


def render_filtered_output(
    source_items: SourceItemHandoff,
    unactionable_registrable_domains: list[str],
    manually_added_domains: list[ManuallyAddedDomain],
    filtered_output: tuple[Path, str],
    *,
    input_domain_routes: dict[str, str] | None = None,
) -> None:
    """Render with explicit per-input routes, defaulting test fixtures to filtered."""
    if input_domain_routes is None:
        routes = {
            association["host"]: "filtered"
            for item in source_items.item_records
            for association in item["target_associations"]
            if association["registrable_domain"] not in unactionable_registrable_domains
        }
        routes.update(
            {item.host: "filtered" for item in manually_added_domains
             if item.registrable_domain not in unactionable_registrable_domains}
        )
    else:
        routes = input_domain_routes
    merger = AggregateOutputMerger()
    merger.write_filtered_source_items(
        merger.eligible_source_items(source_items, routes),
        merger.eligible_manual_hosts(manually_added_domains, routes),
        filtered_output,
    )
