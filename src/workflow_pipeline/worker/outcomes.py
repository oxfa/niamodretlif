"""Route code strings and result meanings defined by Worker."""

from collections.abc import Mapping
from types import MappingProxyType
from typing import Literal

from typing_extensions import TypedDict

class IPLocationOutputFields(TypedDict):
    """IP-location diagnostics shared by raw terminal rows and review output."""

    ip_location_status: str
    ip_location_reason: str
    ip_location_policy_status: str
    ip_location_policy_reason: str
    ip_location_provider: str


ResultRoute = Literal["filtered", "review", "unactionable"]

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


WORKER_TERMINAL_OUTCOMES: Mapping[str, tuple[ResultRoute, str]] = MappingProxyType(
    {
        MANUALLY_SELECTED_FOR_FILTERED_TO_FILTERED: (
            "filtered",
            "host was explicitly selected for filtered output",
        ),
        MANUALLY_SELECTED_FOR_FILTERED_TO_FILTERED_PUBLIC_SUFFIX: (
            "filtered",
            "public suffix input was explicitly selected for filtered output",
        ),
        MANUALLY_ADDED_TO_FILTERED_ACTIONABLE: (
            "filtered",
            "host was explicitly added as actionable",
        ),
        HOST_RESOLUTION_TO_FILTERED_SKIPPED: (
            "filtered",
            "host resolution was skipped",
        ),
        HOST_RESOLUTION_TO_FILTERED_RESOLVES: (
            "filtered",
            "host resolution resolved and IP-location policy is disabled",
        ),
        IP_LOCATION_TO_FILTERED_POLICY_ACCEPTED: (
            "filtered",
            "ip location policy accepted the resolved IP set",
        ),
        DELEGATION_TO_UNACTIONABLE_NS_NXDOMAIN_SOA_ABSENT: (
            "unactionable",
            "delegation NS query returned NXDOMAIN and SOA was absent",
        ),
        DELEGATION_TO_UNACTIONABLE_NS_EMPTY_ANSWER: (
            "unactionable",
            "delegation NS query returned an empty answer",
        ),
        # Both stage handoffs accept this outcome code.
        MANUALLY_SELECTED_FOR_FILTERED_TO_REVIEW_NOT_IN_SOURCES: (
            "review",
            "manually selected entry was not present in any configured source",
        ),
        DELEGATION_TO_REVIEW_NS_NXDOMAIN_SOA_RETRY_EXHAUSTED: (
            "review",
            "delegation NS query returned NXDOMAIN and SOA retry budget was exhausted",
        ),
        DELEGATION_TO_REVIEW_NS_RETRY_EXHAUSTED_SOA_ABSENT: (
            "review",
            "delegation NS retry budget was exhausted and SOA was absent",
        ),
        DELEGATION_TO_REVIEW_NS_RETRY_EXHAUSTED_SOA_RETRY_EXHAUSTED: (
            "review",
            "delegation NS retry budget was exhausted and SOA retry budget was exhausted",
        ),
        DELEGATION_TO_REVIEW_NS_LOOKUP_ERROR: (
            "review",
            "delegation NS lookup failed before a definitive delegation result",
        ),
        HOST_RESOLUTION_TO_REVIEW_RESOLVED_WITHOUT_IP_ADDRESSES: (
            "review",
            "host resolution produced no usable IP addresses",
        ),
        HOST_RESOLUTION_TO_REVIEW_TIMEOUT: (
            "review",
            "host resolution timed out after retries",
        ),
        HOST_RESOLUTION_TO_REVIEW_SERVFAIL: (
            "review",
            "host resolution returned SERVFAIL after retries",
        ),
        HOST_RESOLUTION_TO_REVIEW_NXDOMAIN: (
            "review",
            "host resolution returned NXDOMAIN",
        ),
        HOST_RESOLUTION_TO_REVIEW_NODATA: ("review", "host resolution returned NODATA"),
        IP_LOCATION_TO_REVIEW_LOOKUP_FAILED: (
            "review",
            "ip_location lookup did not produce usable data",
        ),
        IP_LOCATION_TO_REVIEW_POLICY_REJECTED: (
            "review",
            "ip location policy rejected the resolved IP set",
        ),
        IP_LOCATION_TO_REVIEW_REGION_NAME_UNAVAILABLE: (
            "review",
            "ip location policy required a region name unavailable from the provider",
        ),
    }
)

_STAGE_ROUTE_REASONS: Mapping[str, str] = MappingProxyType(
    {
        DELEGATION_TO_HOST_RESOLUTION_NS_RECORDS_EXIST: "delegation NS records exist",
        DELEGATION_TO_HOST_RESOLUTION_NS_NODATA: "delegation NS query returned NODATA",
        DELEGATION_TO_HOST_RESOLUTION_NS_NXDOMAIN_SOA_EXISTS: (
            "delegation NS query returned NXDOMAIN and SOA exists"
        ),
        DELEGATION_TO_HOST_RESOLUTION_NS_RETRY_EXHAUSTED_SOA_EXISTS: (
            "delegation NS retry budget was exhausted and SOA exists"
        ),
        HOST_RESOLUTION_TO_IP_LOCATION_RESOLVES: (
            "host resolution resolved and IP-location policy is enabled"
        ),
    }
)


def worker_route_reason(code: str) -> str | None:
    """Return the reason for a recognized Worker route code."""
    outcome = WORKER_TERMINAL_OUTCOMES.get(code)
    return outcome[1] if outcome is not None else _STAGE_ROUTE_REASONS.get(code)
