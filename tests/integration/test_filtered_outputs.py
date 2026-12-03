"""Tests for configured outputs and source-preserving filtering."""

from __future__ import annotations

import csv
from pathlib import Path

import pytest
import yaml

from tests.support.filtered_output_support import (
    render_filtered_output,
    source_item_handoff,
)
from tests.support.handoff_test_support import (
    prepare_aggregate_handoff_path,
    write_prepared_handoffs,
    parsed_source_fixture,
    prepared_source_fixture,
)
from tests.support.public_suffix_test_support import fixture_public_suffix_snapshot
from tests.support.runtime_stage_support import validated_worker_assignment
from tests.support.worker_result_support import actionable_root_row, filtered_input_row
from workflow_pipeline.prepare.output_config import OutputConfig
from workflow_pipeline.aggregate.invariants import DuplicateOutputInvariantError
from workflow_pipeline.aggregate.output_merge import AggregateOutputMerger
from workflow_pipeline.prepare.pipeline_config import PipelineConfigLoader
from workflow_pipeline.prepare.assignment import (
    WorkerAssignmentPlanner,
    WorkerManifestBuildRequest,
    WorkerPlanningInputs,
)
from workflow_pipeline.prepare.run_writer import PreparedRunWriter
from workflow_pipeline.prepare.models import (
    PreparedInputDomainPlan,
    PreparedInputSet,
    PreparedManualRouting,
    PreparedManualInputs,
    PreparedRootPlan,
    PreparedSources,
)
from workflow_pipeline.prepare.prepare_to_aggregate_manifest import (
    ManuallyAddedDomain,
    aggregate_output_spec_from_config,
    load_prepare_aggregate_manifest,
)
from workflow_pipeline.prepare.sources.jobs import SourceJob
from workflow_pipeline.prepare.sources.parser import DomainEntry, DomainListParser
from workflow_pipeline.worker.public_suffix import current_public_suffix_snapshot
from workflow_pipeline.worker.delegation.lookup import (
    DelegationDnsEvidence,
    DelegationResult,
    DelegationSoaEvidence,
)
from workflow_pipeline.worker.outcomes import WORKER_TERMINAL_OUTCOMES
from workflow_pipeline.worker.profiles import (
    effective_delegation_profile,
    effective_host_resolution_profile,
    effective_ip_location_profile,
)
from workflow_pipeline.worker.routing import DelegationRoutingPolicy, TerminalRouteTransition
from workflow_pipeline.worker.runtime.contracts import (
    AssignedDomain,
    CompletedResultEvidence,
    RegistrableDomainResult,
)
from workflow_pipeline.worker.runtime.result_collector import WorkerResultCollector
from workflow_pipeline.worker.runtime.results import (
    CompletedResultRequest,
    build_completed_result,
)
from workflow_pipeline.worker.worker_to_aggregate_manifest import (
    DelegationResultRow,
    InputDomainResultRow,
    RegistrableDomainResultRow,
    WorkerAggregateManifest,
)


def _root_result(registrable_domain: str, disposition: str) -> dict[str, object]:
    if disposition == "actionable":
        return actionable_root_row(registrable_domain)
    result = DelegationResult(
        domain=registrable_domain,
        dns=DelegationDnsEvidence(ns_nxdomain=True),
        soa=DelegationSoaEvidence(soa_absent=True),
    )
    return {
        "registrable_domain": registrable_domain,
        "disposition": disposition,
        "delegation_result": DelegationResultRow.model_validate(result, from_attributes=True),
    }


def _input_result(
    input_domain: str, registrable_domain: str, route: str, *, terminal_root: bool = False,
) -> dict[str, object]:
    code = {
        "filtered": "host_resolution_to_filtered_skipped",
        "review": "host_resolution_to_review_nxdomain",
        "unactionable": "delegation_to_unactionable_ns_nxdomain_soa_absent",
    }[route]
    if terminal_root:
        code = "delegation_to_unactionable_ns_nxdomain_soa_absent"
    _, reason = WORKER_TERMINAL_OUTCOMES[code]
    return {
        **filtered_input_row(input_domain, registrable_domain),
        "route": route,
        "route_code": code,
        "route_reason": reason,
    }


def _worker_results(roots, inputs) -> WorkerAggregateManifest:
    return WorkerAggregateManifest(
        worker_id="worker-1",
        conclusion="success",
        public_suffix_snapshot_sha256=fixture_public_suffix_snapshot()["sha256"],
        registrable_domain_results=[
            RegistrableDomainResultRow.model_validate(row, from_attributes=True) for row in roots
        ],
        input_domain_results=[InputDomainResultRow.model_validate(row) for row in inputs],
        cache=None,
    )


def _successful_worker(worker_id: str, *, inputs: tuple[str, ...]) -> WorkerAggregateManifest:
    return WorkerAggregateManifest.model_validate({
        "worker_id": worker_id,
        "conclusion": "success",
        "public_suffix_snapshot_sha256": fixture_public_suffix_snapshot()["sha256"],
        "registrable_domain_results": [actionable_root_row()] if inputs else [],
        "input_domain_results": [filtered_input_row(host) for host in inputs],
        "cache": None,
    })


def _typed_result_rows() -> tuple[RegistrableDomainResultRow, InputDomainResultRow]:
    route_code = "host_resolution_to_filtered_skipped"
    root_row = RegistrableDomainResultRow.model_validate(actionable_root_row())
    input_row = InputDomainResultRow.model_validate(
        {
            "input_domain": "example.com",
            "registrable_domain": "example.com",
            "route": "filtered",
            "route_code": route_code,
            "route_reason": "host resolution was skipped",
            "host_resolution_results": [],
            "ip_location_results": [],
            "ip_location_policy": None,
        }
    )
    return root_row, input_row


def test_result_row_validation_compares_typed_and_raw_rows() -> None:
    """Verify result row validation compares typed and raw rows."""
    root_row, input_row = _typed_result_rows()
    merger = AggregateOutputMerger()
    merger.validate_unique_result_rows([("worker-1", [root_row, input_row])])

    with pytest.raises(DuplicateOutputInvariantError) as raised:
        merger.validate_unique_result_rows([
            ("worker-1", [root_row, input_row]),
            ("prepare", [input_row.model_dump(mode="json")]),
        ])

    assert raised.value.output_kind == "aggregate_result_row"
    assert raised.value.context["first_source"] == "worker-1"
    assert raised.value.context["duplicate_source"] == "prepare"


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


@pytest.mark.parametrize(
    ("profile", "location", "format_name"),
    [
        ("block", "https://is.gd/vQFXgT", "plain"),
        ("block_easylist", "https://is.gd/Gkhdor", "adblock"),
    ],
)
def test_block_profiles_publish_their_own_source_format(
    project_root: Path, profile: str, location: str, format_name: str,
) -> None:
    """Each Block profile reads one matching source and owns its publish paths."""
    config = PipelineConfigLoader().load(project_root / "config" / f"{profile}.yaml")
    assert len(config["sources"]) == 1
    source = config["sources"][0]

    assert source["input"]["location"] == location
    assert source["input"]["format"] == format_name
    assert "output" not in source
    assert config["output"] == {
        "filtered": [{"path": f"output/filtered/{profile}.txt", "format": format_name}],
        "review": f"output/review/{profile}.csv",
        "unactionable": f"output/unactionable/{profile}.txt",
    }


def test_sample_config_inherits_stage_defaults_and_resolves_source_override(
    project_root: Path,
) -> None:
    """Load the example with its per-source DNS timeout and shared output paths."""
    config = PipelineConfigLoader().load(
        project_root / "config/domain-pipeline.yaml.sample"
    )
    source = config["sources"][0]

    assert config["output"]["review"] == "output/review/domain-pipeline.csv"
    assert "output" not in source
    assert source["fetch"]["request_timeout"] == 30.0
    assert source["delegation"]["retry_attempts"] == 4
    assert source["dns_query"]["timeout"] == 20.0
    assert source["host_resolution"]["resolve_www_for_registrable_domain"] is True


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
    """Omit a manual host when its fixture root yields no filtered input route."""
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
    results = _successful_worker("worker-01", inputs=("ads.example.com",))

    with pytest.raises(ValueError, match="missing input-domain outcomes"):
        merger.validate_worker_results(source_items, [], [results])


@pytest.mark.parametrize(
    ("reported_inputs", "error"),
    [
        (
            (),
            "missing registrable-domain outcomes",
        ),
        (
            ("other.example.com",),
            "unexpected input-domain result",
        ),
    ],
)
def test_aggregate_rejects_incomplete_or_unexpected_global_results(
    reported_inputs: tuple[str, ...],
    error: str,
) -> None:
    """Reject missing root outcomes and unexpected input-domain routes."""
    merger = AggregateOutputMerger()
    source_items = source_item_handoff(["ads.example.com\n"], file_format="plain")

    results = _successful_worker("worker-01", inputs=reported_inputs)
    with pytest.raises(ValueError, match=error):
        merger.validate_worker_results(source_items, [], [results])


def test_aggregate_rejects_duplicate_results_across_workers() -> None:
    """Reject overlapping assignments reported by two valid Worker handoffs."""
    merger = AggregateOutputMerger()
    source_items = source_item_handoff(["ads.example.com\n"], file_format="plain")
    first = _successful_worker("worker-01", inputs=("ads.example.com",))
    second = _successful_worker("worker-02", inputs=("ads.example.com",))
    with pytest.raises(ValueError, match="duplicate registrable-domain result across workers"):
        merger.validate_worker_results(source_items, [], [first, second])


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
            _input_result("ads.example.com", "example.com", "unactionable", terminal_root=True),
            _input_result("cdn.example.com", "example.com", "unactionable", terminal_root=True),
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


def test_worker_writer_writes_unactionable_input_domain() -> None:
    """Write the input-domain value for an unactionable route."""
    writer = WorkerResultCollector(
        assignment=validated_worker_assignment({"example.com": {"ads.example.com"}}),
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
                entry=AssignedDomain(
                    host="ads.example.com",
                    registrable_domain="example.com",
                ),
                route_transition=transition,
                evidence=CompletedResultEvidence(delegation_result=delegation),
            )
        )
    )

    result = writer.finish().input_domain_results[0]
    assert result.input_domain == "ads.example.com"
    assert result.route == "unactionable"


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
        public_suffix_snapshot=current_public_suffix_snapshot(),
        config={
            "config_name": "block",
            "sources": [{"id": "block", "enabled": True}],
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
        manual_inputs=PreparedManualInputs(
            added_entries={manual_entry.host: manual_entry},
            excluded_hosts={"source.example.com"},
        ),
    )

    run_writer = PreparedRunWriter()
    prepared_run = run_writer.from_prepared_inputs(
        prepared_inputs=prepared_inputs,
        worker_ids=[],
    )
    write_prepared_handoffs(run_writer, prepared_run, state_root=tmp_path)
    persisted_manifest = load_prepare_aggregate_manifest(
        prepare_aggregate_handoff_path(state_root=tmp_path),
    )

    assert (
        prepared_run.prepare_aggregate_manifest.source_records[0]["original_text"]
        == "||source.example.com^"
    )
    assert persisted_manifest.manually_added_domains == [
        ManuallyAddedDomain(
            host="co.uk",
            registrable_domain=None,
        )
    ]
    assert persisted_manifest.excluded_source_hosts == ["source.example.com"]


def test_prepare_emits_empty_manifests_for_every_configured_worker(
    tmp_path: Path, project_root: Path,
) -> None:
    """Keep worker artifacts present even when no root is assigned."""
    config = PipelineConfigLoader().load(project_root / "config/block.yaml")
    source_config = config["sources"][0]
    source_job = SourceJob(
        source_id=source_config["id"],
        input_label="fixture",
        output_stem="block",
        lines=["blocked.example.com\n"],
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

    run_writer = PreparedRunWriter()
    prepared_run = run_writer.from_prepared_inputs(
        prepared_inputs=prepared_inputs,
        worker_ids=["worker-1", "worker-2", "worker-3"],
    )
    committed_paths = write_prepared_handoffs(run_writer, prepared_run, state_root=tmp_path)

    assert [manifest.worker_id for manifest in prepared_run.worker_manifests] == [
        "worker-1",
        "worker-2",
        "worker-3",
    ]
    assert all(
        not manifest.manifest.prepared_metadata.delegation_roots
        for manifest in prepared_run.worker_manifests
    )
    assert len(prepared_run.prepare_aggregate_manifest.worker_ids) == 3
    names = {Path(path).name for path in committed_paths}
    assert names == {
        "prepare-to-aggregate.json",
        "prepare-to-worker-1.json",
        "prepare-to-worker-2.json",
        "prepare-to-worker-3.json",
    }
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
    planning_inputs = WorkerPlanningInputs(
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
        output_config={
            "filtered": [
                {"path": "output/filtered/block.txt", "format": "plain"},
                {"path": "output/filtered/block_easylist.txt", "format": "adblock"},
            ],
            "review": "output/review/block.csv",
            "unactionable": "output/unactionable/block.txt",
        },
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
    payload["aggregate"]["output"]["filtered"] = []

    with pytest.raises(ValueError, match=r"aggregate\.output\.filtered"):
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
    source_config = config["sources"][0]
    entry = DomainEntry(host="ads.example.com", registrable_domain="example.com")
    manifests = WorkerAssignmentPlanner().build_worker_manifests(
        WorkerManifestBuildRequest(
            public_suffix_snapshot=current_public_suffix_snapshot(),
            config_name=config["config_name"],
            runtime=config["worker_runtime"],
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

    assert set(runtime_payload) == {"config_name", "runtime"}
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
