"""Durable route-code vocabulary for pipeline stage transitions."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType
from typing import Final, Literal

ROUTE_FILTERED = "filtered"
ROUTE_REVIEW = "review"
ROUTE_UNACTIONABLE = "unactionable"
ResultRoute = Literal["filtered", "review", "unactionable"]


class PipelineStage(StrEnum):
    """Pipeline stage that owns the routing decision."""

    INPUT_VALIDATION = "input_validation"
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


class RouteCode(StrEnum):
    """Durable route-code values emitted or used internally by routing policies."""

    INPUT_VALIDATION_TO_REVIEW_PUBLIC_SUFFIX = (
        "input_validation_to_review_public_suffix"
    )

    MANUALLY_SELECTED_FOR_FILTERED_TO_FILTERED = (
        "manually_selected_for_filtered_to_filtered"
    )
    MANUALLY_SELECTED_FOR_FILTERED_TO_FILTERED_PUBLIC_SUFFIX = (
        "manually_selected_for_filtered_to_filtered_public_suffix"
    )
    MANUALLY_SELECTED_FOR_FILTERED_TO_REVIEW_NOT_IN_SOURCES = (
        "manually_selected_for_filtered_to_review_not_in_sources"
    )

    MANUALLY_ADDED_TO_FILTERED_ACTIONABLE = "manually_added_to_filtered_actionable"

    DELEGATION_TO_HOST_RESOLUTION_NS_RECORDS_EXIST = (
        "delegation_to_host_resolution_ns_records_exist"
    )
    DELEGATION_TO_HOST_RESOLUTION_NS_NODATA = "delegation_to_host_resolution_ns_nodata"
    DELEGATION_TO_HOST_RESOLUTION_NS_NXDOMAIN_SOA_EXISTS = (
        "delegation_to_host_resolution_ns_nxdomain_soa_exists"
    )
    DELEGATION_TO_HOST_RESOLUTION_NS_RETRY_EXHAUSTED_SOA_EXISTS = (
        "delegation_to_host_resolution_ns_retry_exhausted_soa_exists"
    )
    DELEGATION_TO_UNACTIONABLE_NS_NXDOMAIN_SOA_ABSENT = (
        "delegation_to_unactionable_ns_nxdomain_soa_absent"
    )
    DELEGATION_TO_UNACTIONABLE_NS_EMPTY_ANSWER = (
        "delegation_to_unactionable_ns_empty_answer"
    )
    DELEGATION_TO_REVIEW_NS_NXDOMAIN_SOA_RETRY_EXHAUSTED = (
        "delegation_to_review_ns_nxdomain_soa_retry_exhausted"
    )
    DELEGATION_TO_REVIEW_NS_RETRY_EXHAUSTED_SOA_ABSENT = (
        "delegation_to_review_ns_retry_exhausted_soa_absent"
    )
    DELEGATION_TO_REVIEW_NS_RETRY_EXHAUSTED_SOA_RETRY_EXHAUSTED = (
        "delegation_to_review_ns_retry_exhausted_soa_retry_exhausted"
    )
    DELEGATION_TO_REVIEW_NS_LOOKUP_ERROR = "delegation_to_review_ns_lookup_error"

    HOST_RESOLUTION_TO_FILTERED_SKIPPED = "host_resolution_to_filtered_skipped"
    HOST_RESOLUTION_TO_IP_LOCATION_RESOLVES = "host_resolution_to_ip_location_resolves"
    HOST_RESOLUTION_TO_FILTERED_RESOLVES = "host_resolution_to_filtered_resolves"
    HOST_RESOLUTION_TO_REVIEW_RESOLVED_WITHOUT_IP_ADDRESSES = (
        "host_resolution_to_review_resolved_without_ip_addresses"
    )
    HOST_RESOLUTION_TO_REVIEW_TIMEOUT = "host_resolution_to_review_timeout"
    HOST_RESOLUTION_TO_REVIEW_SERVFAIL = "host_resolution_to_review_servfail"
    HOST_RESOLUTION_TO_REVIEW_NXDOMAIN = "host_resolution_to_review_nxdomain"
    HOST_RESOLUTION_TO_REVIEW_NODATA = "host_resolution_to_review_nodata"

    IP_LOCATION_TO_REVIEW_LOOKUP_FAILED = "ip_location_to_review_lookup_failed"
    IP_LOCATION_TO_FILTERED_POLICY_ACCEPTED = "ip_location_to_filtered_policy_accepted"
    IP_LOCATION_TO_REVIEW_POLICY_REJECTED = "ip_location_to_review_policy_rejected"
    IP_LOCATION_TO_REVIEW_REGION_NAME_UNAVAILABLE = (
        "ip_location_to_review_region_name_unavailable"
    )


TERMINAL_ROUTE_BY_DESTINATION: Final[dict[RouteDestination, ResultRoute]] = {
    RouteDestination.FILTERED: ROUTE_FILTERED,
    RouteDestination.REVIEW: ROUTE_REVIEW,
    RouteDestination.UNACTIONABLE: ROUTE_UNACTIONABLE,
}


@dataclass(frozen=True)
class RouteTransition:
    """Base route transition from one source stage to a next stage or terminal bucket."""

    source_stage: PipelineStage
    destination: RouteDestination
    route_code: RouteCode
    route_reason: str


@dataclass(frozen=True)
class StageRouteTransition(RouteTransition):
    """Non-terminal transition to another worker stage."""

    def __post_init__(self) -> None:
        if self.destination in TERMINAL_ROUTE_BY_DESTINATION:
            raise ValueError(
                f"stage transition cannot target terminal destination: {self.destination}"
            )


@dataclass(frozen=True)
class TerminalRouteTransition(RouteTransition):
    """Terminal transition into a public output route."""

    route: ResultRoute

    def __post_init__(self) -> None:
        expected_route = TERMINAL_ROUTE_BY_DESTINATION.get(self.destination)
        if expected_route is None:
            raise ValueError(
                f"terminal transition cannot target stage destination: {self.destination}"
            )
        if self.route != expected_route:
            raise ValueError(
                f"terminal route {self.route!r} does not match destination "
                f"{self.destination.value!r}"
            )


ROUTE_REASON_TEXT: Mapping[RouteCode, str] = MappingProxyType(
    {
        RouteCode.INPUT_VALIDATION_TO_REVIEW_PUBLIC_SUFFIX: (
            "input is a public suffix rather than a registrable host"
        ),
        RouteCode.MANUALLY_SELECTED_FOR_FILTERED_TO_FILTERED: (
            "host was explicitly selected for filtered output"
        ),
        RouteCode.MANUALLY_SELECTED_FOR_FILTERED_TO_FILTERED_PUBLIC_SUFFIX: (
            "public suffix input was explicitly selected for filtered output"
        ),
        RouteCode.MANUALLY_SELECTED_FOR_FILTERED_TO_REVIEW_NOT_IN_SOURCES: (
            "manually selected entry was not present in any configured source"
        ),
        RouteCode.MANUALLY_ADDED_TO_FILTERED_ACTIONABLE: (
            "host was explicitly added as actionable"
        ),
        RouteCode.DELEGATION_TO_HOST_RESOLUTION_NS_RECORDS_EXIST: (
            "delegation NS records exist"
        ),
        RouteCode.DELEGATION_TO_HOST_RESOLUTION_NS_NODATA: (
            "delegation NS query returned NODATA"
        ),
        RouteCode.DELEGATION_TO_HOST_RESOLUTION_NS_NXDOMAIN_SOA_EXISTS: (
            "delegation NS query returned NXDOMAIN and SOA exists"
        ),
        RouteCode.DELEGATION_TO_HOST_RESOLUTION_NS_RETRY_EXHAUSTED_SOA_EXISTS: (
            "delegation NS retry budget was exhausted and SOA exists"
        ),
        RouteCode.DELEGATION_TO_UNACTIONABLE_NS_NXDOMAIN_SOA_ABSENT: (
            "delegation NS query returned NXDOMAIN and SOA was absent"
        ),
        RouteCode.DELEGATION_TO_UNACTIONABLE_NS_EMPTY_ANSWER: (
            "delegation NS query returned an empty answer"
        ),
        RouteCode.DELEGATION_TO_REVIEW_NS_NXDOMAIN_SOA_RETRY_EXHAUSTED: (
            "delegation NS query returned NXDOMAIN and SOA retry budget was exhausted"
        ),
        RouteCode.DELEGATION_TO_REVIEW_NS_RETRY_EXHAUSTED_SOA_ABSENT: (
            "delegation NS retry budget was exhausted and SOA was absent"
        ),
        RouteCode.DELEGATION_TO_REVIEW_NS_RETRY_EXHAUSTED_SOA_RETRY_EXHAUSTED: (
            "delegation NS retry budget was exhausted and SOA retry budget was exhausted"
        ),
        RouteCode.DELEGATION_TO_REVIEW_NS_LOOKUP_ERROR: (
            "delegation NS lookup failed before a definitive delegation result"
        ),
        RouteCode.HOST_RESOLUTION_TO_FILTERED_SKIPPED: ("host resolution was skipped"),
        RouteCode.HOST_RESOLUTION_TO_IP_LOCATION_RESOLVES: (
            "host resolution resolved and IP-location policy is enabled"
        ),
        RouteCode.HOST_RESOLUTION_TO_FILTERED_RESOLVES: (
            "host resolution resolved and IP-location policy is disabled"
        ),
        RouteCode.HOST_RESOLUTION_TO_REVIEW_RESOLVED_WITHOUT_IP_ADDRESSES: (
            "host resolution produced no usable IP addresses"
        ),
        RouteCode.HOST_RESOLUTION_TO_REVIEW_TIMEOUT: (
            "host resolution timed out after retries"
        ),
        RouteCode.HOST_RESOLUTION_TO_REVIEW_SERVFAIL: (
            "host resolution returned SERVFAIL after retries"
        ),
        RouteCode.HOST_RESOLUTION_TO_REVIEW_NXDOMAIN: (
            "host resolution returned NXDOMAIN"
        ),
        RouteCode.HOST_RESOLUTION_TO_REVIEW_NODATA: ("host resolution returned NODATA"),
        RouteCode.IP_LOCATION_TO_REVIEW_LOOKUP_FAILED: (
            "ip_location lookup did not produce usable data"
        ),
        RouteCode.IP_LOCATION_TO_FILTERED_POLICY_ACCEPTED: (
            "ip location policy accepted the resolved IP set"
        ),
        RouteCode.IP_LOCATION_TO_REVIEW_POLICY_REJECTED: (
            "ip location policy rejected the resolved IP set"
        ),
        RouteCode.IP_LOCATION_TO_REVIEW_REGION_NAME_UNAVAILABLE: (
            "ip location policy required a region name unavailable from the provider"
        ),
    }
)

_TERMINAL_ROUTE_BY_DESTINATION: Mapping[RouteDestination, ResultRoute] = {
    RouteDestination.FILTERED: ROUTE_FILTERED,
    RouteDestination.REVIEW: ROUTE_REVIEW,
    RouteDestination.UNACTIONABLE: ROUTE_UNACTIONABLE,
}


def _reason(route_code: RouteCode) -> str:
    return ROUTE_REASON_TEXT[route_code]


def terminal_transition(
    *,
    source_stage: PipelineStage,
    destination: RouteDestination,
    route_code: RouteCode,
) -> TerminalRouteTransition:
    return TerminalRouteTransition(
        source_stage=source_stage,
        destination=destination,
        route_code=route_code,
        route_reason=_reason(route_code),
        route=_TERMINAL_ROUTE_BY_DESTINATION[destination],
    )


def stage_transition(
    *,
    source_stage: PipelineStage,
    destination: RouteDestination,
    route_code: RouteCode,
) -> StageRouteTransition:
    return StageRouteTransition(
        source_stage=source_stage,
        destination=destination,
        route_code=route_code,
        route_reason=_reason(route_code),
    )
