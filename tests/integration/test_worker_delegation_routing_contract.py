"""Contract coverage for delegation and routing associated input domains."""

from __future__ import annotations

import asyncio

from tests.support.runtime_stage_support import actionable_delegation, review_delegation
from workflow_pipeline.worker.delegation.lookup import DelegationResult
from workflow_pipeline.worker.routing import DelegationRoutingPolicy, TerminalRouteTransition
from workflow_pipeline.worker.runtime.busy_state import BusyStateRecorder
from workflow_pipeline.worker.runtime.contracts import (
    AssignedDomain,
    RegistrableDomainWorkItem,
    ParsedInputDomain,
    RegistrableDomainResult,
    RuntimeItemPosition,
    RuntimeManualRouting,
)
from workflow_pipeline.worker.runtime.queues import RuntimeQueueSet
from workflow_pipeline.worker.runtime.results import CompletedResultRequest
from workflow_pipeline.worker.runtime.stages import DelegationStage


class _DummyRuntime:
    """Capture delegation lookups and result emissions from the delegation stage."""

    def __init__(self, delegation_result: DelegationResult) -> None:
        self.delegation_result = delegation_result
        self.busy_state = BusyStateRecorder()
        self.lookup_calls: list[tuple[dict[str, object], str]] = []
        self.registrable_domain_results: list[RegistrableDomainResult] = []
        self.completed_requests: list[CompletedResultRequest] = []

    async def lookup_delegation(
        self, delegation_profile: dict[str, object], registrable_domain: str
    ) -> DelegationResult:
        """Record the delegation lookup and return the configured result."""
        self.lookup_calls.append((delegation_profile, registrable_domain))
        return self.delegation_result

    async def put_registrable_domain_result(
        self, queue_bundle: RuntimeQueueSet, result: RegistrableDomainResult
    ) -> None:
        """Record the completed registrable-domain result for later assertions."""
        _ = queue_bundle
        self.registrable_domain_results.append(result)

    async def put_completed(
        self, queue_bundle: RuntimeQueueSet, request: CompletedResultRequest
    ) -> None:
        """Record a completed result for later assertions."""
        _ = queue_bundle
        self.completed_requests.append(request)

    def log_delegation_fanout(
        self, registrable_domain: str, item_count: int
    ) -> None:
        """Accept the stage fan-out report for this test runtime."""
        _ = registrable_domain, item_count


def _parsed(
    input_domain: str,
    *,
    sequence: int,
    total: int,
    manually_selected_for_filtered: bool = False,
    manually_added: bool = False,
) -> ParsedInputDomain:
    return ParsedInputDomain(
        entry=AssignedDomain(host=input_domain, registrable_domain="example.com"),
        position=RuntimeItemPosition(sequence=sequence, total=total),
        manual_routing=RuntimeManualRouting(
            manually_selected_for_filtered=manually_selected_for_filtered,
            manually_added=manually_added,
        ),
    )


def _consume(
    delegation_result: DelegationResult,
    items: tuple[ParsedInputDomain, ...],
) -> _DummyRuntime:
    async def run() -> _DummyRuntime:
        runtime = _DummyRuntime(delegation_result)
        queue_bundle = RuntimeQueueSet.create()
        await queue_bundle.delegation_input.put(
            RegistrableDomainWorkItem(
                registrable_domain="example.com",
                delegation_profile={"profile": "test"},
                items=items,
            )
        )
        await queue_bundle.delegation_input.put(None)
        await DelegationStage(runtime).consume(queue_bundle)
        return runtime

    return asyncio.run(run())


def test_consume_checks_delegation_once_and_routes_each_input_domain() -> None:
    """Check delegation once and route each input domain."""
    result = actionable_delegation()
    items = (
        _parsed(
            "www.example.com",
            sequence=0,
            total=2,
            manually_selected_for_filtered=True,
        ),
        _parsed("shop.example.com", sequence=1, total=2),
    )

    runtime = _consume(result, items)

    assert runtime.lookup_calls == [({"profile": "test"}, "example.com")]
    assert len(runtime.registrable_domain_results) == 1
    registrable_domain_result = runtime.registrable_domain_results[0]
    assert registrable_domain_result.registrable_domain == "example.com"
    assert registrable_domain_result.disposition == "actionable"
    assert registrable_domain_result.delegation_result is result

    assert {request.entry.host for request in runtime.completed_requests} == {
        "www.example.com",
        "shop.example.com",
    }
    assert len(runtime.completed_requests) == len(items)
    assert all(
        request.evidence.delegation_result is result
        for request in runtime.completed_requests
    )
    assert next(
        request
        for request in runtime.completed_requests
        if request.entry.host == "www.example.com"
    ).route_transition.route_code == (
        "manually_selected_for_filtered_to_filtered"
    )
    assert next(
        request
        for request in runtime.completed_requests
        if request.entry.host == "shop.example.com"
    ).route_transition.route_code == "host_resolution_to_filtered_skipped"


def test_terminal_delegation_outcome_takes_precedence_over_manual_routing() -> None:
    """Terminal delegation outcome takes precedence over manual routing."""
    result = review_delegation()
    items = (
        _parsed(
            "www.example.com",
            sequence=0,
            total=2,
            manually_selected_for_filtered=True,
        ),
        _parsed(
            "shop.example.com",
            sequence=1,
            total=2,
            manually_added=True,
        ),
    )

    runtime = _consume(result, items)
    terminal_transition = DelegationRoutingPolicy().for_result(result)
    assert isinstance(terminal_transition, TerminalRouteTransition)

    assert len(runtime.lookup_calls) == 1
    assert len(runtime.registrable_domain_results) == 1
    assert runtime.registrable_domain_results[0].delegation_result is result
    assert runtime.registrable_domain_results[0].disposition == terminal_transition.route
    assert len(runtime.completed_requests) == len(items)
    assert all(
        request.route_transition == terminal_transition
        for request in runtime.completed_requests
    )
    assert all(
        request.evidence.delegation_result is result
        for request in runtime.completed_requests
    )
