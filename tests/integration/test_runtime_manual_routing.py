"""Tests for source-blind per-input-domain worker routing."""

from __future__ import annotations

import asyncio

from tests.support.runtime_stage_support import (
    actionable_delegation,
    capture_completed_runtime,
    review_delegation,
)
from workflow_pipeline.pipeline_run.route_codes import RouteCode
from workflow_pipeline.prepare.sources.parser import DomainEntry
from workflow_pipeline.worker.routing import (
    DelegationRoutingPolicy,
    ManualRoutingPolicy,
)
from workflow_pipeline.worker.runtime.contracts import (
    ParsedInputDomain,
    RuntimeItemPosition,
    RuntimeManualRouting,
)
from workflow_pipeline.worker.runtime.queues import RuntimeQueueSet
from workflow_pipeline.worker.runtime.stages import DelegationStage


def _parsed(
    *,
    input_domain: str = "www.example.com",
    manually_selected_for_filtered: bool = False,
    manually_added: bool = False,
    host_resolution_enabled: bool = False,
) -> ParsedInputDomain:
    """Build one input-domain work item with explicit routing settings."""
    return ParsedInputDomain(
        entry=DomainEntry(host=input_domain, registrable_domain="example.com"),
        position=RuntimeItemPosition(sequence=0, total=1),
        manual_routing=RuntimeManualRouting(
            manually_selected_for_filtered=manually_selected_for_filtered,
            manually_added=manually_added,
        ),
        host_resolution_profile={"resolve_www_for_registrable_domain": False}
        if host_resolution_enabled
        else None,
    )


def test_manual_selection_does_not_override_root_review_outcome() -> None:
    """Manual selection does not override root review outcome."""
    runtime = capture_completed_runtime()
    stage = DelegationStage(runtime)
    result = review_delegation()

    asyncio.run(
        stage.route(
            RuntimeQueueSet.create(),
            _parsed(manually_selected_for_filtered=True),
            result,
        )
    )

    assert len(runtime.requests) == 1
    assert runtime.requests[0].route_transition == DelegationRoutingPolicy().for_result(
        result
    )
    assert (
        runtime.requests[0].route_transition.route_code
        == RouteCode.DELEGATION_TO_REVIEW_NS_LOOKUP_ERROR
    )


def test_manual_addition_does_not_override_root_review_outcome() -> None:
    """Manual addition does not override root review outcome."""
    runtime = capture_completed_runtime()
    stage = DelegationStage(runtime)
    result = review_delegation()

    asyncio.run(
        stage.route(
            RuntimeQueueSet.create(), _parsed(manually_added=True), result
        )
    )

    assert len(runtime.requests) == 1
    assert runtime.requests[0].route_transition == DelegationRoutingPolicy().for_result(
        result
    )


def test_manual_routes_apply_after_actionable_root_outcome() -> None:
    """Manual routes apply after actionable root outcome."""
    runtime = capture_completed_runtime()
    stage = DelegationStage(runtime)
    queue_bundle = RuntimeQueueSet.create()

    asyncio.run(
        stage.route(
            queue_bundle,
            _parsed(manually_selected_for_filtered=True),
            actionable_delegation(),
        )
    )
    asyncio.run(
        stage.route(
            queue_bundle,
            _parsed(manually_added=True),
            actionable_delegation(),
        )
    )

    assert [request.route_transition for request in runtime.requests] == [
        ManualRoutingPolicy().selected_for_filtered(),
        ManualRoutingPolicy().manually_added_actionable(),
    ]


def test_host_disabled_route_is_filtered_and_host_enabled_is_queued() -> None:
    """Host disabled route is filtered and host enabled is queued."""
    runtime = capture_completed_runtime()
    stage = DelegationStage(runtime)
    queue_bundle = RuntimeQueueSet.create()
    result = actionable_delegation()

    asyncio.run(stage.route(queue_bundle, _parsed(), result))
    asyncio.run(
        stage.route(
            queue_bundle,
            _parsed(host_resolution_enabled=True),
            result,
        )
    )

    assert len(runtime.requests) == 1
    assert runtime.requests[0].route_transition.route_code == (
        RouteCode.HOST_RESOLUTION_TO_FILTERED_SKIPPED
    )
    queued = queue_bundle.delegation_to_host_resolution.get_nowait()
    assert queued is not None
    assert queued.parsed.entry.host == "www.example.com"
