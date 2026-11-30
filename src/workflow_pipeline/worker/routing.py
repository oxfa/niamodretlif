"""Route Worker evidence and assigned manual inputs."""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Any

from workflow_pipeline.pipeline_run.route_codes import (
    PipelineStage,
    RouteCode,
    RouteDestination,
    StageRouteTransition,
    TerminalRouteTransition,
    stage_transition,
    terminal_transition,
)

_DELEGATION_STAGE_ROUTE_CODES: Mapping[str, RouteCode] = MappingProxyType(
    {
        "ns_records_exist": RouteCode.DELEGATION_TO_HOST_RESOLUTION_NS_RECORDS_EXIST,
        "ns_nodata": RouteCode.DELEGATION_TO_HOST_RESOLUTION_NS_NODATA,
        "ns_nxdomain_soa_exists": (
            RouteCode.DELEGATION_TO_HOST_RESOLUTION_NS_NXDOMAIN_SOA_EXISTS
        ),
        "ns_retry_exhausted_soa_exists": (
            RouteCode.DELEGATION_TO_HOST_RESOLUTION_NS_RETRY_EXHAUSTED_SOA_EXISTS
        ),
    }
)

_DELEGATION_TERMINAL_ROUTE_CODES: Mapping[str, tuple[RouteDestination, RouteCode]] = (
    MappingProxyType(
        {
            "ns_nxdomain_soa_absent": (
                RouteDestination.UNACTIONABLE,
                RouteCode.DELEGATION_TO_UNACTIONABLE_NS_NXDOMAIN_SOA_ABSENT,
            ),
            "ns_empty_answer": (
                RouteDestination.UNACTIONABLE,
                RouteCode.DELEGATION_TO_UNACTIONABLE_NS_EMPTY_ANSWER,
            ),
            "ns_nxdomain_soa_retry_exhausted": (
                RouteDestination.REVIEW,
                RouteCode.DELEGATION_TO_REVIEW_NS_NXDOMAIN_SOA_RETRY_EXHAUSTED,
            ),
            "ns_retry_exhausted_soa_absent": (
                RouteDestination.REVIEW,
                RouteCode.DELEGATION_TO_REVIEW_NS_RETRY_EXHAUSTED_SOA_ABSENT,
            ),
            "ns_retry_exhausted_soa_retry_exhausted": (
                RouteDestination.REVIEW,
                RouteCode.DELEGATION_TO_REVIEW_NS_RETRY_EXHAUSTED_SOA_RETRY_EXHAUSTED,
            ),
        }
    )
)


class ManualRoutingPolicy:
    """Route manual input decisions."""

    def source_stages(self) -> tuple[PipelineStage, ...]:
        """Return stages owned by this policy."""
        return (
            PipelineStage.MANUALLY_SELECTED_FOR_FILTERED,
            PipelineStage.MANUALLY_ADDED,
        )

    def selected_for_filtered(self) -> TerminalRouteTransition:
        """Route a manually selected entry to filtered output."""
        return terminal_transition(
            source_stage=PipelineStage.MANUALLY_SELECTED_FOR_FILTERED,
            destination=RouteDestination.FILTERED,
            route_code=RouteCode.MANUALLY_SELECTED_FOR_FILTERED_TO_FILTERED,
        )

    def manually_added_actionable(self) -> TerminalRouteTransition:
        """Route a manually added entry to filtered output."""
        return terminal_transition(
            source_stage=PipelineStage.MANUALLY_ADDED,
            destination=RouteDestination.FILTERED,
            route_code=RouteCode.MANUALLY_ADDED_TO_FILTERED_ACTIONABLE,
        )


class DelegationRoutingPolicy:
    """Route delegation evidence to host resolution, review, or unactionable."""

    def source_stages(self) -> tuple[PipelineStage, ...]:
        """Return stages owned by this policy."""
        return (PipelineStage.DELEGATION,)

    def for_result(self, result: Any) -> StageRouteTransition | TerminalRouteTransition:
        """Route one delegation lookup result to the next stage or terminal bucket."""
        status = str(getattr(result, "status", ""))
        stage_route_code = _DELEGATION_STAGE_ROUTE_CODES.get(status)
        if stage_route_code is not None:
            return stage_transition(
                source_stage=PipelineStage.DELEGATION,
                destination=RouteDestination.HOST_RESOLUTION,
                route_code=stage_route_code,
            )
        destination, route_code = _DELEGATION_TERMINAL_ROUTE_CODES.get(
            status,
            (RouteDestination.REVIEW, RouteCode.DELEGATION_TO_REVIEW_NS_LOOKUP_ERROR),
        )
        return terminal_transition(
            source_stage=PipelineStage.DELEGATION,
            destination=destination,
            route_code=route_code,
        )


class HostResolutionRoutingPolicy:
    """Route host-resolution evidence to IP-location, filtered, or review."""

    def source_stages(self) -> tuple[PipelineStage, ...]:
        """Return stages owned by this policy."""
        return (PipelineStage.HOST_RESOLUTION,)

    def skipped(self) -> TerminalRouteTransition:
        """Route a skipped host-resolution stage to filtered output."""
        return terminal_transition(
            source_stage=PipelineStage.HOST_RESOLUTION,
            destination=RouteDestination.FILTERED,
            route_code=RouteCode.HOST_RESOLUTION_TO_FILTERED_SKIPPED,
        )

    def for_result(
        self,
        result: Any,
        *,
        ip_location_enabled: bool,
    ) -> StageRouteTransition | TerminalRouteTransition:
        """Route one host-resolution result to IP location, filtered, or review."""
        status = str(getattr(result, "status", ""))
        if status == "resolved":
            if ip_location_enabled:
                return stage_transition(
                    source_stage=PipelineStage.HOST_RESOLUTION,
                    destination=RouteDestination.IP_LOCATION,
                    route_code=RouteCode.HOST_RESOLUTION_TO_IP_LOCATION_RESOLVES,
                )
            return terminal_transition(
                source_stage=PipelineStage.HOST_RESOLUTION,
                destination=RouteDestination.FILTERED,
                route_code=RouteCode.HOST_RESOLUTION_TO_FILTERED_RESOLVES,
            )
        if status == "nxdomain":
            route_code = RouteCode.HOST_RESOLUTION_TO_REVIEW_NXDOMAIN
        elif status == "nodata":
            route_code = RouteCode.HOST_RESOLUTION_TO_REVIEW_NODATA
        elif status == "timeout":
            route_code = RouteCode.HOST_RESOLUTION_TO_REVIEW_TIMEOUT
        elif status == "servfail":
            route_code = RouteCode.HOST_RESOLUTION_TO_REVIEW_SERVFAIL
        else:
            route_code = (
                RouteCode.HOST_RESOLUTION_TO_REVIEW_RESOLVED_WITHOUT_IP_ADDRESSES
            )
        return terminal_transition(
            source_stage=PipelineStage.HOST_RESOLUTION,
            destination=RouteDestination.REVIEW,
            route_code=route_code,
        )


class IpLocationRoutingPolicy:
    """Route IP-location provider and policy evidence to a terminal transition."""

    def source_stages(self) -> tuple[PipelineStage, ...]:
        """Return stages owned by this policy."""
        return (PipelineStage.IP_LOCATION,)

    def lookup_failed(self) -> TerminalRouteTransition:
        """Route an IP-location lookup failure to review."""
        return terminal_transition(
            source_stage=PipelineStage.IP_LOCATION,
            destination=RouteDestination.REVIEW,
            route_code=RouteCode.IP_LOCATION_TO_REVIEW_LOOKUP_FAILED,
        )

    def for_policy(
        self,
        policy: Any | None,
        results: list[Any],
        policy_payload: dict[str, Any],
    ) -> TerminalRouteTransition:
        """Route IP-location policy evidence to filtered or review output."""
        if policy is None:
            return self.lookup_failed()
        if str(getattr(policy, "status", "")) == "accepted":
            return terminal_transition(
                source_stage=PipelineStage.IP_LOCATION,
                destination=RouteDestination.FILTERED,
                route_code=RouteCode.IP_LOCATION_TO_FILTERED_POLICY_ACCEPTED,
            )
        include = policy_payload.get("include", {})
        exclude = policy_payload.get("exclude", {})
        has_region_rules = bool(
            include.get("regions", []) or exclude.get("regions", [])
        )
        if has_region_rules and any(
            bool(getattr(result, "usable", False))
            and not str(getattr(result, "region_name", "")).strip()
            for result in results
        ):
            return terminal_transition(
                source_stage=PipelineStage.IP_LOCATION,
                destination=RouteDestination.REVIEW,
                route_code=RouteCode.IP_LOCATION_TO_REVIEW_REGION_NAME_UNAVAILABLE,
            )
        return terminal_transition(
            source_stage=PipelineStage.IP_LOCATION,
            destination=RouteDestination.REVIEW,
            route_code=RouteCode.IP_LOCATION_TO_REVIEW_POLICY_REJECTED,
        )
