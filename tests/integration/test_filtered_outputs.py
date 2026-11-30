"""Tests for configured outputs and source-preserving filtering."""

from __future__ import annotations
import csv
import json
from pathlib import Path
from types import SimpleNamespace
import pytest
import yaml
from tests.support.filtered_output_support import render_filtered_output, source_item_handoff

from tests.support.worker_result_support import actionable_root_row

from tests.support.handoff_test_support import parsed_source_fixture, prepared_source_fixture

from tests.support.runtime_stage_support import write_filtered_worker_result

from workflow_pipeline.aggregate.output_merge import AggregateOutputMerger
from workflow_pipeline.prepare.assignment import (
    PreparedBatchPlanningInputs,
    WorkerAssignmentPlanner,
    WorkerManifestBuildRequest,
    aggregate_output_spec_from_config,
)
from workflow_pipeline.prepare.batch_writer import PreparedBatchWriter
from workflow_pipeline.prepare.config.loader import PipelineConfigLoader
from workflow_pipeline.prepare.config.models import OutputConfig
from workflow_pipeline.prepare.models import (
    PreparedInputDomainPlan,
    PreparedInputSet,
    PreparedSources,
    PreparedManualRouting,
    PreparedRootPlan,
)
from workflow_pipeline.prepare.prepare_to_aggregate_manifest import (
    ManuallyAddedDomain,
    load_prepare_aggregate_manifest_for_batch,
)
from workflow_pipeline.prepare.delegation import (
    effective_delegation_profile,
    effective_host_resolution_profile,
    effective_ip_location_profile,
)
from workflow_pipeline.prepare.sources.jobs import SourceJob
from workflow_pipeline.prepare.sources.parser import DomainEntry, DomainListParser
from workflow_pipeline.routing.policies import (
    ROUTE_REASON_TEXT,
    DelegationRoutingPolicy,
)
from workflow_pipeline.routing.route_codes import RouteCode, TerminalRouteTransition
from workflow_pipeline.worker.delegation.lookup import (
    DelegationDnsEvidence,
    DelegationResult,
    DelegationSoaEvidence,
)
from workflow_pipeline.worker.output.invariants import DuplicateOutputInvariantError
from workflow_pipeline.worker.output.writer import ResultOutputWriter
from workflow_pipeline.worker.runtime.contracts import (
    CompletedResultEvidence,
    RegistrableDomainResult,
)
from workflow_pipeline.worker.runtime.results import CompletedResultRequest, build_completed_result
from workflow_pipeline.worker.worker_to_aggregate_manifest import (
    InputDomainResultRow,
    RegistrableDomainResultRow,
)


def _root_result(registrable_domain: str, disposition: str) -> dict[str, object]:
    return {
        "registrable_domain": registrable_domain,
        "disposition": disposition,
        "delegation_result": {},
    }


def _input_result(
    input_domain: str, registrable_domain: str, route: str
) -> dict[str, object]:
    return {
        "input_domain": input_domain,
        "registrable_domain": registrable_domain,
        "route": route,
        "route_code": "test_route",
        "route_reason": "test reason",
        "host_resolution_results": [],
        "ip_location_results": [],
        "ip_location_policy": None,
    }


def _worker_results(
    roots: list[dict[str, object]], inputs: list[dict[str, object]]
) -> SimpleNamespace:
    return SimpleNamespace(
        worker_id="worker-1",
        handoff_finalized=True,
        registrable_domain_results=roots,
        input_domain_results=inputs,
    )


def _typed_audit_rows() -> tuple[RegistrableDomainResultRow, InputDomainResultRow]:
    route_code = RouteCode.HOST_RESOLUTION_TO_FILTERED_SKIPPED
    root_row = RegistrableDomainResultRow.model_validate(actionable_root_row())
    input_row = InputDomainResultRow.model_validate(
        {
            "input_domain": "example.com",
            "registrable_domain": "example.com",
            "route": "filtered",
            "route_code": route_code,
            "route_reason": ROUTE_REASON_TEXT[route_code],
            "host_resolution_results": [],
            "ip_location_results": [],
            "ip_location_policy": None,
        }
    )
    return root_row, input_row


def test_audit_merger_serializes_typed_worker_result_rows(tmp_path: Path) -> None:
    """Audit merger serializes typed worker result rows."""
    root_row, input_row = _typed_audit_rows()
    output_path = tmp_path / "audit" / "results.jsonl"

    AggregateOutputMerger().merge_audit_payloads(
        [("worker-1", [root_row, input_row])], output_path
    )

    actual_rows = [
        json.loads(line)
        for line in output_path.read_text(encoding="utf-8").splitlines()
    ]
    expected_rows = [
        root_row.model_dump(mode="json"),
        input_row.model_dump(mode="json"),
    ]
    assert actual_rows == sorted(
        expected_rows,
        key=lambda row: json.dumps(row, sort_keys=True, separators=(",", ":")),
    )


def test_source_item_handoff_requires_prepare_parse_results() -> None:
    """Do not rebuild source associations by reparsing original lines."""
    with pytest.raises(
        ValueError,
        match="prepare parse results are missing for configured source 'source'",
    ):
        source_item_handoff(
            ["ads.example.com\n"],
            file_format="plain",
            supply_parsed_source_file=False,
        )


def test_block_config_explicitly_configures_each_filtered_output(project_root: Path) -> None:
    """The block config lists every publish output at config scope."""
    config = PipelineConfigLoader().load(project_root / "config/block.yaml")
    source = config["domain_processing"]["sources"][0]

    assert source["input"]["location"] == (
        "https://raw.githubusercontent.com/privacy-protection-tools/anti-AD/"
        "refs/heads/master/anti-ad-easylist.txt"
    )
    assert source["input"]["format"] == "adblock"
    assert "output" not in source
    assert config["output"] == {
        "filtered": [
            {"path": "output/filtered/block.txt", "format": "plain"},
            {
                "path": "output/filtered/block_easylist.txt",
                "format": "adblock",
            },
        ],
        "review": "output/review/block.csv",
        "unactionable": "output/unactionable/block.txt",
    }


def test_sample_config_inherits_defaults_and_keeps_outputs_at_root(project_root: Path) -> None:
    """Resolve default source settings while keeping output config at root."""
    config = PipelineConfigLoader().load(
        project_root / "config/domain-pipeline.yaml.sample"
    )
    source = config["domain_processing"]["sources"][0]

    assert config["output"]["review"] == "output/review/domain-pipeline.csv"
    assert "output" not in source
    assert source["fetch"] == config["domain_processing"]["fallback_settings"]["fetch"]
    assert source["delegation"] == config["domain_processing"]["fallback_settings"]["delegation"]
    assert source["host_resolution"]["resolve_www_for_registrable_domain"] is True
    assert (
        config["domain_processing"]["fallback_settings"]["host_resolution"]["resolve_www_for_registrable_domain"]
        is True
    )


@pytest.mark.parametrize(
    ("output_format", "expected"),
    [
        ("plain", "manual.example.net\n"),
        ("hosts", "0.0.0.0 manual.example.net\n"),
        ("adblock", "||manual.example.net^\n"),
    ],
)
def test_aggregate_renders_actionable_manual_additions(
    tmp_path: Path, output_format: str, expected: str
) -> None:
    """Render unmatched manual additions in each configured output format."""
    target_path = tmp_path / "filtered" / "manual.txt"

    render_filtered_output(
        source_item_handoff([], file_format="plain"),
        [],
        [
            ManuallyAddedDomain(
                host="manual.example.net",
                registrable_domain="example.net",
            )
        ],
        (target_path, output_format),
    )

    assert target_path.read_text(encoding="utf-8") == expected


def test_aggregate_omits_unactionable_manual_additions(tmp_path: Path) -> None:
    """Filter separately handed-off manual hosts by their registrable domain."""
    target_path = tmp_path / "filtered" / "manual.txt"

    render_filtered_output(
        source_item_handoff([], file_format="plain"),
        ["example.net"],
        [
            ManuallyAddedDomain(
                host="manual.example.net",
                registrable_domain="example.net",
            )
        ],
        (target_path, "plain"),
    )

    assert target_path.read_text(encoding="utf-8") == ""


def test_filtered_renderer_joins_each_target_to_its_input_domain_route(
    tmp_path: Path,
) -> None:
    """Render only filtered associations while retaining route-free valid inputs."""
    source_items = source_item_handoff(
        [
            "0.0.0.0 review.example.com filtered.example.com\n",
            "0.0.0.0 co.uk\n",
        ],
        file_format="hosts",
    )
    manual = [
        ManuallyAddedDomain(
            host="manual.example.net", registrable_domain="example.net"
        ),
        ManuallyAddedDomain(host="com", registrable_domain=None),
    ]
    target_path = tmp_path / "filtered" / "route-joined.txt"

    render_filtered_output(
        source_items,
        [],
        manual,
        (target_path, "plain"),
        input_domain_routes={
            "review.example.com": "review",
            "filtered.example.com": "filtered",
            "manual.example.net": "filtered",
        },
    )

    assert target_path.read_text(encoding="utf-8") == (
        "filtered.example.com\nco.uk\ncom\nmanual.example.net\n"
    )


def test_aggregate_validates_global_root_and_input_domain_coverage() -> None:
    """Require one outcome per mapped root and registrable manual input."""
    merger = AggregateOutputMerger()
    source_items = source_item_handoff(
        ["ads.example.com\n", "cdn.example.com\n", "co.uk\n"],
        file_format="plain",
    )
    manual = [
        ManuallyAddedDomain(
            host="manual.example.net", registrable_domain="example.net"
        ),
        ManuallyAddedDomain(host="com", registrable_domain=None),
    ]
    results = _worker_results(
        [
            _root_result("example.com", "actionable"),
            _root_result("example.net", "actionable"),
        ],
        [
            _input_result("ads.example.com", "example.com", "review"),
            _input_result("cdn.example.com", "example.com", "filtered"),
            _input_result("manual.example.net", "example.net", "unactionable"),
        ],
    )

    routes = merger.validate_worker_results(source_items, manual, [results])

    assert routes == {
        "ads.example.com": "review",
        "cdn.example.com": "filtered",
        "manual.example.net": "unactionable",
    }
    assert merger.unactionable_input_domains(routes) == ["manual.example.net"]


def test_aggregate_rejects_missing_input_domain_outcome() -> None:
    """Do not treat an omitted final route as a filtered association."""
    merger = AggregateOutputMerger()
    source_items = source_item_handoff(
        ["ads.example.com\n", "cdn.example.com\n"],
        file_format="plain",
    )
    results = _worker_results(
        [_root_result("example.com", "actionable")],
        [_input_result("ads.example.com", "example.com", "filtered")],
    )

    with pytest.raises(ValueError, match="missing input-domain outcomes"):
        merger.validate_worker_results(source_items, [], [results])


@pytest.mark.parametrize(
    ("root_results", "input_results", "error"),
    [
        (
            [],
            [_input_result("ads.example.com", "example.com", "filtered")],
            "missing registrable-domain outcomes",
        ),
        (
            [_root_result("example.com", "actionable")],
            [_input_result("other.example.com", "example.com", "filtered")],
            "unexpected input-domain result",
        ),
    ],
)
def test_aggregate_rejects_incomplete_or_unexpected_global_results(
    root_results: list[dict[str, object]],
    input_results: list[dict[str, object]],
    error: str,
) -> None:
    """Reject missing root outcomes and unexpected input-domain routes."""
    merger = AggregateOutputMerger()
    source_items = source_item_handoff(["ads.example.com\n"], file_format="plain")

    with pytest.raises(ValueError, match=error):
        merger.validate_worker_results(
            source_items,
            [],
            [_worker_results(root_results, input_results)],
        )


@pytest.mark.parametrize("duplicate_kind", ["root", "input"])
def test_aggregate_rejects_duplicate_results_across_workers(
    duplicate_kind: str,
) -> None:
    """Reject duplicated global outcomes even when each worker is finalized."""
    merger = AggregateOutputMerger()
    source_items = source_item_handoff(["ads.example.com\n"], file_format="plain")
    root = _root_result("example.com", "actionable")
    input_row = _input_result("ads.example.com", "example.com", "filtered")
    first = _worker_results([root], [input_row])
    second = _worker_results(
        [root] if duplicate_kind == "root" else [],
        [] if duplicate_kind == "root" else [input_row],
    )

    expected_error = (
        "duplicate registrable-domain result"
        if duplicate_kind == "root"
        else "duplicate input-domain result"
    )
    with pytest.raises(ValueError, match=expected_error):
        merger.validate_worker_results(source_items, [], [first, second])


def test_aggregate_requires_terminal_root_route_fanout() -> None:
    """A review root cannot have a filtered child input-domain route."""
    merger = AggregateOutputMerger()
    source_items = source_item_handoff(
        ["ads.example.com\n", "cdn.example.com\n"],
        file_format="plain",
    )
    results = _worker_results(
        [_root_result("example.com", "review")],
        [
            _input_result("ads.example.com", "example.com", "review"),
            _input_result("cdn.example.com", "example.com", "filtered"),
        ],
    )

    with pytest.raises(ValueError, match="terminal root outcome"):
        merger.validate_worker_results(source_items, [], [results])


def test_unactionable_output_uses_input_domains_under_terminal_root() -> None:
    """Publish each routed child domain instead of replacing them with the root."""
    merger = AggregateOutputMerger()
    source_items = source_item_handoff(
        ["ads.example.com\n", "cdn.example.com\n"],
        file_format="plain",
    )
    results = _worker_results(
        [_root_result("example.com", "unactionable")],
        [
            _input_result("ads.example.com", "example.com", "unactionable"),
            _input_result("cdn.example.com", "example.com", "unactionable"),
        ],
    )

    routes = merger.validate_worker_results(source_items, [], [results])

    assert merger.unactionable_input_domains(routes) == [
        "ads.example.com",
        "cdn.example.com",
    ]


def test_aggregate_review_projection_drops_prepare_source_details(
    tmp_path: Path,
) -> None:
    """Keep the published review rows source-blind after prepare merging."""
    target_path = tmp_path / "review.csv"
    AggregateOutputMerger().merge_review_payloads(
        [
            (
                "prepare",
                [
                    {
                        "host": "manual.example.net",
                        "registrable_domain": "example.net",
                        "route_code": "manual_input_review",
                        "review_reason": "manual input needs review",
                        "source_id": "source-secret",
                        "source_input_label": "private-feed.txt",
                        "source_url": "https://example.invalid/private-feed",
                        "original_text": "private source line",
                        "source_line_number": "3",
                    }
                ],
            )
        ],
        target_path,
    )

    with target_path.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        assert reader.fieldnames is not None
        assert not {
            "source_id",
            "source_input_label",
            "source_url",
            "original_text",
            "source_line_number",
        } & set(reader.fieldnames)
        rows = list(reader)
    assert rows[0]["host"] == "manual.example.net"


def test_duplicate_review_rows_across_worker_and_prepare_are_rejected(
    tmp_path: Path,
) -> None:
    """Duplicate review rows across worker and prepare are rejected."""
    destination = tmp_path / "review.csv"
    destination.write_bytes(b"previous review\n")
    review = {"host": "ads.example.com", "registrable_domain": "example.com"}
    prepare_review = {**review, "source_id": "private-source"}
    with pytest.raises(DuplicateOutputInvariantError) as raised:
        AggregateOutputMerger().merge_review_payloads(
            [("worker-1", [review]), ("prepare", [prepare_review])], destination
        )
    assert raised.value.output_kind == "aggregate_review_row"
    assert raised.value.duplicate_key == review["host"]
    assert destination.read_bytes() == b"previous review\n"


def test_worker_writer_does_not_create_filtered_output(tmp_path: Path) -> None:
    """Keep input-domain results source-blind without a worker filtered file."""
    output_directory = tmp_path / "worker-output"
    domain_results_path = tmp_path / "worker-domain-results.jsonl"
    writer = ResultOutputWriter(
        output_spec={
            "domain_results": str(domain_results_path),
            "review": str(output_directory / "review-results-by-input-domain" / "worker.csv"),
            "unactionable": str(output_directory / "unactionable-input-domains" / "worker.txt"),
        },
        expected_input_domains_by_root={"example.com": {"ads.example.com"}},
    )
    write_filtered_worker_result(writer, "ads.example.com")

    assert not (output_directory / "filtered").exists()
    envelope = json.loads(domain_results_path.read_text(encoding="utf-8"))
    assert set(envelope) == {"registrable_domain_results", "input_domain_results"}
    assert envelope["input_domain_results"][0]["input_domain"] == "ads.example.com"
    assert "source_id" not in envelope["input_domain_results"][0]


def test_worker_writer_writes_unactionable_input_domain(tmp_path: Path) -> None:
    """Write the input-domain value for an unactionable route."""
    output_directory = tmp_path / "worker-output"
    domain_results_path = tmp_path / "worker-domain-results.jsonl"
    writer = ResultOutputWriter(
        output_spec={
            "domain_results": str(domain_results_path),
            "review": str(output_directory / "review-results-by-input-domain" / "worker.csv"),
            "unactionable": str(output_directory / "unactionable-input-domains" / "worker.txt"),
        },
        expected_input_domains_by_root={"example.com": {"ads.example.com"}},
    )
    delegation = DelegationResult(
        domain="example.com",
        dns=DelegationDnsEvidence(),
        soa=DelegationSoaEvidence(),
        no_nameservers=True,
    )
    transition = DelegationRoutingPolicy().for_result(delegation)
    assert isinstance(transition, TerminalRouteTransition)
    writer.add_root_result(
        RegistrableDomainResult(
            registrable_domain="example.com",
            disposition="unactionable",
            delegation_result=delegation,
        )
    )
    writer.add(
        build_completed_result(
            CompletedResultRequest(
                entry=DomainEntry(
                    host="ads.example.com",
                    registrable_domain="example.com",
                ),
                route_transition=transition,
                evidence=CompletedResultEvidence(delegation_result=delegation),
            )
        )
    )

    writer.write()

    unactionable_path = output_directory / "unactionable-input-domains" / "worker.txt"
    assert unactionable_path.read_text(encoding="utf-8") == "ads.example.com\n"


def test_prepare_aggregate_manifest_persists_manual_additions_and_exclusions(
    tmp_path: Path,
) -> None:
    """Persist manual additions on the prepare-to-aggregate handoff."""
    source_job = SourceJob(
        source_id="block",
        input_label="fixture",
        output_stem="block",
        lines=["||source.example.com^\n"],
        config={"input": {"format": "adblock"}},
    )
    parsed_source_file = DomainListParser().parse_source_file(
        source_job.lines,
        source_name=source_job.input_label,
        forced_format="adblock",
    )
    manual_entry = DomainEntry(host="co.uk", registrable_domain=None)
    prepared_inputs = PreparedInputSet(
        config={
            "config_name": "block",
            "domain_processing": {"sources": [{"id": "block", "enabled": True}]},
            "output": {
                "filtered": [{"path": "output/filtered/block.txt", "format": "plain"}],
                "review": "output/review/block.csv",
                "unactionable": "output/unactionable/block.txt",
            },
        },
        sources=PreparedSources(
            jobs_by_id={"block": source_job},
            parsed_entry_count=1,
            entries_by_source={"block": []},
            parsed_files={source_job.source_id: parsed_source_file},
        ),
        manual_routing_by_host={},
        root_plans={},
        preparation_terminal_rows=[],
        manually_added_entries={manual_entry.host: manual_entry},
        excluded_source_hosts={"source.example.com"},
    )

    batch_writer = PreparedBatchWriter()
    batch = batch_writer.from_prepared_inputs(
        prepared_inputs=prepared_inputs,
        worker_ids=[],
        batch_id="batch",
    )
    batch_writer.write(batch, state_root=tmp_path)
    persisted_manifest = load_prepare_aggregate_manifest_for_batch(
        batch_id="batch",
        state_root=tmp_path,
    )

    assert batch.source_item_handoff.item_records[0]["original_text"] == "||source.example.com^"
    assert persisted_manifest.manually_added_domains == [
        ManuallyAddedDomain(
            host="co.uk",
            registrable_domain=None,
        )
    ]
    assert persisted_manifest.excluded_source_hosts == ["source.example.com"]


def test_batch_emits_empty_manifests_for_every_configured_worker(
    tmp_path: Path, project_root: Path,
) -> None:
    """Keep worker artifacts present even when no root is assigned."""
    config = PipelineConfigLoader().load(project_root / "config/block.yaml")
    source_config = config["domain_processing"]["sources"][0]
    source_job = SourceJob(
        source_id=source_config["id"],
        input_label="fixture",
        output_stem="block",
        lines=["||blocked.example.com^\n"],
        config=source_config,
    )
    parsed_source_file = DomainListParser().parse_source_file(
        source_job.lines,
        source_name=source_job.input_label,
        forced_format=source_config["input"]["format"],
    )
    prepared_inputs = prepared_source_fixture(
        config, parsed_source_fixture(source_job, parsed_source_file)
    )

    batch_writer = PreparedBatchWriter()
    batch = batch_writer.from_prepared_inputs(
        prepared_inputs=prepared_inputs,
        worker_ids=["worker-1", "worker-2", "worker-3"],
        batch_id="batch",
    )
    committed_paths = batch_writer.write(batch, state_root=tmp_path)

    assert [manifest.worker_id for manifest in batch.worker_manifests] == [
        "worker-1",
        "worker-2",
        "worker-3",
    ]
    assert all(
        not manifest.manifest.prepared_metadata.delegation_roots
        for manifest in batch.worker_manifests
    )
    assert len(batch.prepare_aggregate_manifest.worker_ids) == 3
    names = {Path(path).name for path in committed_paths}
    assert {
        "source-items.jsonl", "source-item-index.json", "source-item-diagnostics.jsonl",
    } <= names
    assert not {"source-line-index.csv", "source-formats.csv", "preparation-review.csv"} & names
    assert all("source_inputs" not in Path(path).parts for path in committed_paths)


def test_worker_assignment_balances_unique_input_domain_counts() -> None:
    """Assign large roots first, weighting each root by its unique input domains."""
    input_counts = {
        "example.com": 5,
        "example.net": 4,
        "example.org": 3,
        "example.co.uk": 1,
    }
    root_plans = {
        root: PreparedRootPlan(
            registrable_domain=root,
            delegation_profile={"query": "shared"},
            input_domains={
                f"host-{index}.{root}": PreparedInputDomainPlan(
                    host=f"host-{index}.{root}",
                    manual_routing=PreparedManualRouting(),
                )
                for index in range(count)
            },
        )
        for root, count in input_counts.items()
    }
    planning_inputs = PreparedBatchPlanningInputs(
        root_plans=root_plans,
    )

    worker_root_plans, domain_counts = WorkerAssignmentPlanner().assign(
        planning_inputs=planning_inputs,
        worker_ids=["worker-1", "worker-2"],
    )

    assert {
        worker_id: set(plans) for worker_id, plans in worker_root_plans.items()
    } == {
        "worker-1": {"example.com", "example.co.uk"},
        "worker-2": {"example.net", "example.org"},
    }
    assert dict(domain_counts.items()) == {
        "worker-1": 6,
        "worker-2": 7,
    }
    assert sum(
        len(plan.input_domains)
        for plans in worker_root_plans.values()
        for plan in plans.values()
    ) == sum(input_counts.values())


def test_aggregate_spec_uses_only_configured_output_paths() -> None:
    """Resolve configured filtered files without a derived default output."""
    spec = aggregate_output_spec_from_config(
        {
            "config_name": "block",
            "output": {
                "filtered": [
                    {"path": "output/filtered/block.txt", "format": "plain"},
                    {
                        "path": "output/filtered/block_easylist.txt",
                        "format": "adblock",
                    },
                ],
                "review": "output/review/block.csv",
                "unactionable": "output/unactionable/block.txt",
            },
            "domain_processing": {"sources": [{"enabled": True}, {"enabled": True}]},
        }
    )

    assert [(item.path, item.format) for item in spec.filtered] == [
        ("output/filtered/block.txt", "plain"),
        ("output/filtered/block_easylist.txt", "adblock"),
    ]
    assert spec.review == "output/review/block.csv"
    assert spec.unactionable == "output/unactionable/block.txt"


def test_config_requires_at_least_one_filtered_output(project_root: Path) -> None:
    """Require each config to define at least one filtered output."""
    config_path = project_root / "config/block.yaml"
    payload = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    payload["output"]["filtered"] = []

    with pytest.raises(ValueError, match="output.filtered"):
        PipelineConfigLoader().load_payload(
            payload,
            config_namespace="block",
            config_path=config_path,
        )


@pytest.mark.parametrize(
    "config_path",
    ["config/block.yaml", "config/direct.yaml"],
)
def test_additional_filtered_outputs_are_not_sent_to_worker_runtime(
    config_path: str, project_root: Path,
) -> None:
    """Keep aggregate-only filtered output settings out of worker manifests."""
    config = PipelineConfigLoader().load(project_root / config_path)
    source_config = config["domain_processing"]["sources"][0]
    entry = DomainEntry(host="ads.example.com", registrable_domain="example.com")
    manifests = WorkerAssignmentPlanner().build_worker_manifests(
        WorkerManifestBuildRequest(
            config=config,
            batch_id="batch",
            worker_ids=["worker-1"],
            worker_root_plans={
                "worker-1": {
                    "example.com": PreparedRootPlan(
                        registrable_domain="example.com",
                        delegation_profile=effective_delegation_profile(source_config),
                        input_domains={
                            entry.host: PreparedInputDomainPlan(
                                host=entry.host,
                                manual_routing=PreparedManualRouting(),
                                host_resolution_profile=(
                                    effective_host_resolution_profile(source_config)
                                    if source_config["host_resolution"]["enabled"]
                                    else None
                                ),
                                ip_location_profile=(
                                    effective_ip_location_profile(source_config)
                                    if source_config["host_resolution"]["enabled"]
                                    and source_config["ip_location"]["enabled"]
                                    else None
                                ),
                            )
                        },
                    )
                }
            },
        )
    )
    runtime_spec = manifests[0].manifest.runtime_spec
    runtime_payload = runtime_spec.model_dump(mode="json")

    assert set(runtime_payload) == {
        "config_name",
        "cache",
        "runtime",
        "output_spec",
        "debug_log_path",
    }
    assert set(runtime_spec.output_spec.model_dump()) == {
        "result_root",
        "unactionable",
        "review",
        "domain_results",
        "cache",
    }
    assert "filtered" not in runtime_payload
    assert "sources" not in runtime_payload


def test_output_paths_must_be_unique_and_safe() -> None:
    """Reject duplicate paths and paths that could escape the publish worktree."""
    with pytest.raises(ValueError, match="output paths must be unique"):
        OutputConfig.model_validate(
            {
                "filtered": [
                    {"path": "output/extra.txt"},
                    {"path": "output/extra.txt", "format": "adblock"},
                ],
                "review": "output/review.csv",
                "unactionable": "output/unactionable.txt",
            }
        )

    with pytest.raises(ValueError, match="safe relative path"):
        OutputConfig.model_validate(
            {
                "filtered": [
                    {"path": "../outside.txt"},
                ],
                "review": "output/review.csv",
                "unactionable": "output/unactionable.txt",
            }
        )
