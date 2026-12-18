"""Worker-local exact-coverage checks for registrable-domain and input-domain results."""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

import pytest

from tests.support.handoff_test_support import (
    worker_aggregate_handoff_path,
)
from tests.support.public_suffix_test_support import fixture_public_suffix_snapshot
from tests.support.runtime_stage_support import validated_worker_assignment
from tests.support.worker_result_support import (
    actionable_registrable_domain_row,
    filtered_input_row,
)
from workflow_pipeline.aggregate.review import (
    REVIEW_OUTPUT_COLUMNS,
    ReviewRowProjector,
    write_projected_review_rows,
)
from workflow_pipeline.worker.delegation.lookup import (
    DelegationDnsEvidence,
    DelegationResult,
)
from workflow_pipeline.worker.host_resolution.lookup import (
    HostResolutionAddressEvidence,
    HostResolutionDnsEvidence,
    HostResolutionResult,
)
from workflow_pipeline.worker.ip_location.providers import (
    IPLocationResult,
    LocationPolicyDecision,
)
from workflow_pipeline.worker.outcomes import WORKER_TERMINAL_OUTCOMES
from workflow_pipeline.worker.runtime.result_collector import (
    validate_assignment_coverage,
)
from workflow_pipeline.worker.worker_to_aggregate_manifest import (
    WorkerAggregateManifest,
    WorkerDomainResultsEnvelope,
    load_worker_aggregate_manifest,
    validate_worker_result_bundle,
    worker_review_facts,
)


def _validate_result(expected_input_domains_by_registrable_domain, envelope):
    assignment = validated_worker_assignment(expected_input_domains_by_registrable_domain)
    validate_assignment_coverage(assignment, envelope)
    validate_worker_result_bundle(
        registrable_domain_results=envelope.registrable_domain_results,
        input_domain_results=envelope.input_domain_results,
    )


def _envelope(
    *,
    domain_results: list[dict[str, object]] | None = None,
    inputs: list[dict[str, object]] | None = None,
) -> WorkerDomainResultsEnvelope:
    return WorkerDomainResultsEnvelope.model_validate(
        {
            "registrable_domain_results": domain_results
            if domain_results is not None
            else [actionable_registrable_domain_row()],
            "input_domain_results": inputs
            if inputs is not None
            else [filtered_input_row()],
        }
    )


def test_rejects_missing_registrable_domain_result() -> None:
    """Rejects missing registrable-domain result."""
    with pytest.raises(
        ValueError,
        match="worker registrable-domain results do not match assigned registrable domains",
    ):
        _validate_result(
            expected_input_domains_by_registrable_domain={
                "example.com": {"example.com"},
                "example.org": {"example.org"},
            },
            envelope=_envelope(),
        )


def test_rejects_duplicate_registrable_domain_result() -> None:
    """Rejects duplicate registrable-domain result."""
    with pytest.raises(
        ValueError, match="worker registrable-domain results contain duplicates"
    ):
        _validate_result(
            expected_input_domains_by_registrable_domain={"example.com": {"example.com"}},
            envelope=_envelope(domain_results=[
                actionable_registrable_domain_row(), actionable_registrable_domain_row(),
            ]),
        )


def test_rejects_unexpected_registrable_domain_result() -> None:
    """Rejects unexpected registrable-domain result."""
    with pytest.raises(
        ValueError,
        match="worker registrable-domain results do not match assigned registrable domains",
    ):
        _validate_result(
            expected_input_domains_by_registrable_domain={"example.com": {"example.com"}},
            envelope=_envelope(domain_results=[
                actionable_registrable_domain_row(),
                actionable_registrable_domain_row("example.org"),
            ]),
        )


def test_rejects_missing_input_domain_result() -> None:
    """Rejects missing input domain result."""
    with pytest.raises(
        ValueError, match="worker input-domain results do not match assigned domains"
    ):
        _validate_result(
            expected_input_domains_by_registrable_domain={
                "example.com": {"example.com", "ads.example.com"}
            },
            envelope=_envelope(),
        )


def test_rejects_duplicate_input_domain_result() -> None:
    """Rejects duplicate input domain result."""
    with pytest.raises(
        ValueError, match="worker input-domain results contain duplicates"
    ):
        _validate_result(
            expected_input_domains_by_registrable_domain={"example.com": {"example.com"}},
            envelope=_envelope(inputs=[filtered_input_row(), filtered_input_row()]),
        )


def test_rejects_unexpected_input_domain_result() -> None:
    """Rejects unexpected input domain result."""
    with pytest.raises(
        ValueError, match="worker input-domain results do not match assigned domains"
    ):
        _validate_result(
            expected_input_domains_by_registrable_domain={"example.com": {"example.com"}},
            envelope=_envelope(
                inputs=[filtered_input_row(), filtered_input_row("ads.example.com")]
            ),
        )


def _write_finalized_results(
    state_root: Path,
    *,
    domain_results: list[dict[str, object]],
    inputs: list[dict[str, object]],
) -> None:
    identity = {"worker_id": "worker-1"}
    result = worker_aggregate_handoff_path(state_root=state_root, **identity)
    result.parent.mkdir(parents=True, exist_ok=True)
    result.write_text(json.dumps({
        **identity, "conclusion": "success", "cache": None,
        "public_suffix_snapshot_sha256": fixture_public_suffix_snapshot()["sha256"],
        "registrable_domain_results": domain_results, "input_domain_results": inputs,
    }))


def _load_finalized_results(state_root: Path) -> WorkerAggregateManifest:
    identity = {"worker_id": "worker-1"}
    return load_worker_aggregate_manifest(
        worker_aggregate_handoff_path(state_root=state_root, **identity), **identity,
    )


@pytest.mark.parametrize(
    ("domain_results", "inputs", "message"),
    [
        ([], [filtered_input_row()], "has no delegation result in its worker bundle"),
        (
            [actionable_registrable_domain_row()], [],
            "has no input-domain results in its worker bundle",
        ),
    ],
    ids=["input-without-registrable-domain", "registrable-domain-without-input"],
)
def test_finalized_worker_rejects_split_registrable_and_input_domain_results(
    tmp_path: Path,
    domain_results: list[dict[str, object]],
    inputs: list[dict[str, object]],
    message: str,
) -> None:
    """Finalized worker rejects split registrable-domain and input-domain results."""
    _write_finalized_results(tmp_path, domain_results=domain_results, inputs=inputs)
    with pytest.raises(ValueError, match=message):
        _load_finalized_results(tmp_path)


_TERMINAL_ROUTE_CODE = "delegation_to_review_ns_lookup_error"


def _review_registrable_domain(domain: str) -> dict[str, object]:
    return {
        "registrable_domain": domain,
        "disposition": "review",
        "delegation_result": asdict(
            DelegationResult(
                domain=domain, dns=DelegationDnsEvidence(ns_lookup_error=True)
            )
        ),
    }


def _review_input_row(
    host: str, registrable_domain: str, route_code: str, **evidence: object
) -> dict[str, object]:
    return {
        **filtered_input_row(host, registrable_domain),
        "route": "review",
        "route_code": route_code,
        "route_reason": WORKER_TERMINAL_OUTCOMES[route_code][1],
        **evidence,
    }


@pytest.mark.parametrize(
    ("route_code", "downstream_evidence", "message"),
    [
        (
            "delegation_to_review_ns_retry_exhausted_soa_absent",
            {},
            "does not follow its terminal delegation outcome",
        ),
        (
            _TERMINAL_ROUTE_CODE,
            {
                "host_resolution_results": [
                    asdict(HostResolutionResult(host="example.com"))
                ]
            },
            "has downstream evidence after terminal delegation",
        ),
        (
            _TERMINAL_ROUTE_CODE,
            {
                "ip_location_results": [
                    asdict(IPLocationResult("192.0.2.1", "fixture", "", "", "", "ok"))
                ]
            },
            "has downstream evidence after terminal delegation",
        ),
        (
            _TERMINAL_ROUTE_CODE,
            {
                "ip_location_policy": asdict(
                    LocationPolicyDecision("rejected", "", [], [])
                )
            },
            "has downstream evidence after terminal delegation",
        ),
    ],
    ids=["wrong-review-code", "host-evidence", "ip-evidence", "ip-policy"],
)
def test_finalized_worker_requires_exact_terminal_delegation_fanout(
    tmp_path: Path,
    route_code: str,
    downstream_evidence: dict[str, object],
    message: str,
) -> None:
    """Reject a conflicting terminal route or downstream evidence for its input."""
    host = "example.com"
    _write_finalized_results(
        tmp_path,
        domain_results=[_review_registrable_domain(host)],
        inputs=[_review_input_row(host, host, route_code, **downstream_evidence)],
    )
    with pytest.raises(ValueError, match=message):
        _load_finalized_results(tmp_path)


def test_final_review_bytes_use_ordered_worker_evidence(tmp_path: Path) -> None:
    """Final review bytes use ordered worker evidence."""
    host_code = "host_resolution_to_review_servfail"
    ip_code = "ip_location_to_review_lookup_failed"
    ip_host = "ip.example.com"
    host_queries = [
        HostResolutionResult(
            host="example.com",
            dns=HostResolutionDnsEvidence(a_servfail=True),
            detail="cname_loop",
        ),
        HostResolutionResult(
            host="www.example.com",
            dns=HostResolutionDnsEvidence(a_servfail=True),
            detail="cname_depth_exceeded",
        ),
    ]
    ip_query = HostResolutionResult(
        host=ip_host,
        dns=HostResolutionDnsEvidence(a_exists=True),
        addresses=HostResolutionAddressEvidence(
            ipv4_addresses=["192.0.2.1", "192.0.2.2"]
        ),
    )
    location_results = [
        IPLocationResult(
            "192.0.2.1", "first-provider", "", "", "", "request_failed", "request_failed"
        ),
        IPLocationResult(
            "192.0.2.2", "rate-limited-provider", "", "", "", "rate_limited", "rate_limited"
        ),
    ]
    _write_finalized_results(
        tmp_path,
        domain_results=[
            actionable_registrable_domain_row(), _review_registrable_domain("example.net"),
        ],
        inputs=[
            _review_input_row("example.net", "example.net", _TERMINAL_ROUTE_CODE),
            _review_input_row(
                ip_host,
                "example.com",
                ip_code,
                host_resolution_results=[asdict(ip_query)],
                ip_location_results=[asdict(result) for result in location_results],
            ),
            _review_input_row(
                "example.com",
                "example.com",
                host_code,
                host_resolution_results=[asdict(result) for result in host_queries],
            ),
        ],
    )
    manifest = _load_finalized_results(tmp_path)
    assert manifest is not None
    review_path = tmp_path / "final-review.csv"
    write_projected_review_rows(
        review_path, ReviewRowProjector().project_many(worker_review_facts(manifest))
    )
    expected = (
        ",".join(f'"{column}"' for column in REVIEW_OUTPUT_COLUMNS) + "\r\n"
        '"example.com","example.com","host_resolution_to_review_servfail",'
        '"CNAME loop detected during host resolution","ns_records_exist",'
        '"ns_records_exist","servfail","CNAME loop detected during host resolution",'
        '"skipped","skipped","skipped","skipped",""\r\n'
        '"example.net","example.net","delegation_to_review_ns_lookup_error",'
        '"delegation NS lookup failed before a definitive delegation result",'
        '"ns_lookup_error","ns_lookup_error","skipped","skipped","skipped","skipped",'
        '"skipped","skipped",""\r\n'
        '"ip.example.com","example.com","ip_location_to_review_lookup_failed",'
        '"ip_location lookup failed because the ip_location provider rate limited the request",'
        '"ns_records_exist","ns_records_exist","resolved","resolved","rate_limited",'
        '"rate_limited","skipped","skipped","rate-limited-provider"\r\n'
    )
    assert review_path.read_bytes() == expected.encode("utf-8")
