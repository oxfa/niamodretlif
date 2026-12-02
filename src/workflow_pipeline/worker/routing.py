"""Route Worker evidence and assigned manual inputs."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from workflow_pipeline.worker import outcomes


class PipelineStage(StrEnum):
    """Pipeline stage that owns the routing decision."""

    MANUALLY_SELECTED_FOR_FILTERED = "manually_selected_for_filtered"
    MANUALLY_ADDED = "manually_added"
    DELEGATION = "delegation"
    HOST_RESOLUTION = "host_resolution"
    IP_LOCATION = "ip_location"


class RouteDestination(StrEnum):
    """Next stage or terminal output bucket for one route transition."""

    HOST_RESOLUTION = "host_resolution"
    IP_LOCATION = "ip_location"
    FILTERED = "filtered"
    REVIEW = "review"
    UNACTIONABLE = "unactionable"


_TERMINAL_ROUTE_BY_DESTINATION: Mapping[RouteDestination, outcomes.ResultRoute] = (
    MappingProxyType(
        {
            RouteDestination.FILTERED: "filtered",
            RouteDestination.REVIEW: "review",
            RouteDestination.UNACTIONABLE: "unactionable",
        }
    )
)


@dataclass(frozen=True)
class RouteTransition:
    """Base route transition from one source stage to a next stage or terminal bucket."""

    source_stage: PipelineStage
    destination: RouteDestination
    route_code: str
    route_reason: str


@dataclass(frozen=True)
class TerminalRouteTransition(RouteTransition):
    """Terminal transition into a public output route."""

    route: outcomes.ResultRoute

    def __post_init__(self) -> None:
        expected_route = _TERMINAL_ROUTE_BY_DESTINATION.get(self.destination)
        if expected_route is None:
            raise ValueError(
                f"terminal transition cannot target stage destination: {self.destination}"
            )
        if self.route != expected_route:
            raise ValueError(
                f"terminal route {self.route!r} does not match destination "
                f"{self.destination.value!r}"
            )


def _terminal_transition(
    *, source_stage: PipelineStage, route_code: str
) -> TerminalRouteTransition:
    route, reason = outcomes.WORKER_TERMINAL_OUTCOMES[route_code]
    return TerminalRouteTransition(
        source_stage=source_stage,
        destination=RouteDestination(route),
        route_code=route_code,
        route_reason=reason,
        route=route,
    )


@dataclass(frozen=True)
class StageRouteTransition(RouteTransition):
    """Non-terminal transition to another worker stage."""

    def __post_init__(self) -> None:
        if self.destination in _TERMINAL_ROUTE_BY_DESTINATION:
            raise ValueError(
                f"stage transition cannot target terminal destination: {self.destination}"
            )


def stage_transition(
    *,
    source_stage: PipelineStage,
    destination: RouteDestination,
    route_code: str,
) -> StageRouteTransition:
    """Build a transition to the next Worker stage."""
    reason = outcomes.worker_route_reason(route_code)
    if reason is None:
        raise KeyError(route_code)
    return StageRouteTransition(
        source_stage=source_stage,
        destination=destination,
        route_code=route_code,
        route_reason=reason,
    )


_DELEGATION_STAGE_ROUTE_CODES: Mapping[str, str] = MappingProxyType(
    {
        "ns_records_exist": outcomes.DELEGATION_TO_HOST_RESOLUTION_NS_RECORDS_EXIST,
        "ns_nodata": outcomes.DELEGATION_TO_HOST_RESOLUTION_NS_NODATA,
        "ns_nxdomain_soa_exists": (
            outcomes.DELEGATION_TO_HOST_RESOLUTION_NS_NXDOMAIN_SOA_EXISTS
        ),
        "ns_retry_exhausted_soa_exists": (
            outcomes.DELEGATION_TO_HOST_RESOLUTION_NS_RETRY_EXHAUSTED_SOA_EXISTS
        ),
    }
)

_DELEGATION_TERMINAL_ROUTE_CODES: Mapping[str, str] = MappingProxyType(
    {
        "ns_nxdomain_soa_absent": (
            outcomes.DELEGATION_TO_UNACTIONABLE_NS_NXDOMAIN_SOA_ABSENT
        ),
        "ns_empty_answer": outcomes.DELEGATION_TO_UNACTIONABLE_NS_EMPTY_ANSWER,
        "ns_nxdomain_soa_retry_exhausted": (
            outcomes.DELEGATION_TO_REVIEW_NS_NXDOMAIN_SOA_RETRY_EXHAUSTED
        ),
        "ns_retry_exhausted_soa_absent": (
            outcomes.DELEGATION_TO_REVIEW_NS_RETRY_EXHAUSTED_SOA_ABSENT
        ),
        "ns_retry_exhausted_soa_retry_exhausted": (
            outcomes.DELEGATION_TO_REVIEW_NS_RETRY_EXHAUSTED_SOA_RETRY_EXHAUSTED
        ),
    }
)


def delegation_is_actionable(status: str) -> bool:
    """Return whether the delegation status allows downstream processing."""
    return status in _DELEGATION_STAGE_ROUTE_CODES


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
        return _terminal_transition(
            source_stage=PipelineStage.MANUALLY_SELECTED_FOR_FILTERED,
            route_code=outcomes.MANUALLY_SELECTED_FOR_FILTERED_TO_FILTERED,
        )

    def manually_added_actionable(self) -> TerminalRouteTransition:
        """Route a manually added entry to filtered output."""
        return _terminal_transition(
            source_stage=PipelineStage.MANUALLY_ADDED,
            route_code=outcomes.MANUALLY_ADDED_TO_FILTERED_ACTIONABLE,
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
        route_code = _DELEGATION_TERMINAL_ROUTE_CODES.get(
            status,
            outcomes.DELEGATION_TO_REVIEW_NS_LOOKUP_ERROR,
        )
        return _terminal_transition(
            source_stage=PipelineStage.DELEGATION,
            route_code=route_code,
        )


class HostResolutionRoutingPolicy:
    """Route host-resolution evidence to IP-location, filtered, or review."""

    def source_stages(self) -> tuple[PipelineStage, ...]:
        """Return stages owned by this policy."""
        return (PipelineStage.HOST_RESOLUTION,)

    def skipped(self) -> TerminalRouteTransition:
        """Route a skipped host-resolution stage to filtered output."""
        return _terminal_transition(
            source_stage=PipelineStage.HOST_RESOLUTION,
            route_code=outcomes.HOST_RESOLUTION_TO_FILTERED_SKIPPED,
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
                    route_code=outcomes.HOST_RESOLUTION_TO_IP_LOCATION_RESOLVES,
                )
            return _terminal_transition(
                source_stage=PipelineStage.HOST_RESOLUTION,
                route_code=outcomes.HOST_RESOLUTION_TO_FILTERED_RESOLVES,
            )
        if status == "nxdomain":
            route_code = outcomes.HOST_RESOLUTION_TO_REVIEW_NXDOMAIN
        elif status == "nodata":
            route_code = outcomes.HOST_RESOLUTION_TO_REVIEW_NODATA
        elif status == "timeout":
            route_code = outcomes.HOST_RESOLUTION_TO_REVIEW_TIMEOUT
        elif status == "servfail":
            route_code = outcomes.HOST_RESOLUTION_TO_REVIEW_SERVFAIL
        else:
            route_code = (
                outcomes.HOST_RESOLUTION_TO_REVIEW_RESOLVED_WITHOUT_IP_ADDRESSES
            )
        return _terminal_transition(
            source_stage=PipelineStage.HOST_RESOLUTION,
            route_code=route_code,
        )


class IpLocationRoutingPolicy:
    """Route IP-location provider and policy evidence to a terminal transition."""

    def source_stages(self) -> tuple[PipelineStage, ...]:
        """Return stages owned by this policy."""
        return (PipelineStage.IP_LOCATION,)

    def lookup_failed(self) -> TerminalRouteTransition:
        """Route an IP-location lookup failure to review."""
        return _terminal_transition(
            source_stage=PipelineStage.IP_LOCATION,
            route_code=outcomes.IP_LOCATION_TO_REVIEW_LOOKUP_FAILED,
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
            return _terminal_transition(
                source_stage=PipelineStage.IP_LOCATION,
                route_code=outcomes.IP_LOCATION_TO_FILTERED_POLICY_ACCEPTED,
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
            return _terminal_transition(
                source_stage=PipelineStage.IP_LOCATION,
                route_code=outcomes.IP_LOCATION_TO_REVIEW_REGION_NAME_UNAVAILABLE,
            )
        return _terminal_transition(
            source_stage=PipelineStage.IP_LOCATION,
            route_code=outcomes.IP_LOCATION_TO_REVIEW_POLICY_REJECTED,
        )
