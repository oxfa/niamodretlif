"""Project and write final review CSV rows."""

from __future__ import annotations

import csv
from collections.abc import Iterable, Mapping
from pathlib import Path

from workflow_pipeline.prepare.outcomes import PREPARE_ROUTE_REASONS
from workflow_pipeline.worker.outcomes import IPLocationOutputFields
from workflow_pipeline.worker import outcomes

REVIEW_OUTPUT_COLUMNS = (
    "host",
    "registrable_domain",
    "route_code",
    "review_reason",
    "delegation_status",
    "delegation_reason",
    "host_resolution_status",
    "host_resolution_reason",
    "ip_location_status",
    "ip_location_reason",
    "ip_location_policy_status",
    "ip_location_policy_reason",
    "ip_location_provider",
)
_IP_LOCATION_LOOKUP_FAILURE_REVIEW_REASON = {
    "rate_limited": (
        "ip_location lookup failed because the ip_location provider rate limited the request"
    ),
    "invalid_payload": (
        "ip_location lookup failed because the ip_location provider returned unusable data"
    ),
    "request_failed": (
        "ip_location lookup failed because the ip_location provider request failed"
    ),
}


class ReviewOutputRow(IPLocationOutputFields):
    """Typed projection used by the review CSV output."""

    host: str
    registrable_domain: str
    route_code: str
    review_reason: str
    delegation_status: str
    delegation_reason: str
    host_resolution_status: str
    host_resolution_reason: str


def review_reason_for_row(row: Mapping[str, object]) -> str:
    """Return a user-facing reason for why one row landed in review output."""
    route_code = str(row.get("route_code", ""))
    host_resolution_reason = str(row.get("host_resolution_reason", ""))
    host_resolution_status = str(row.get("host_resolution_status", ""))
    if (
        route_code
        in {
            outcomes.HOST_RESOLUTION_TO_REVIEW_NXDOMAIN,
            outcomes.HOST_RESOLUTION_TO_REVIEW_NODATA,
            outcomes.HOST_RESOLUTION_TO_REVIEW_TIMEOUT,
            outcomes.HOST_RESOLUTION_TO_REVIEW_SERVFAIL,
            outcomes.HOST_RESOLUTION_TO_REVIEW_RESOLVED_WITHOUT_IP_ADDRESSES,
        }
        and host_resolution_reason
        and host_resolution_reason != host_resolution_status
    ):
        return host_resolution_reason
    if route_code == outcomes.IP_LOCATION_TO_REVIEW_LOOKUP_FAILED:
        ip_location_reason = str(row.get("ip_location_reason", ""))
        specific_reason = _IP_LOCATION_LOOKUP_FAILURE_REVIEW_REASON.get(
            ip_location_reason
        )
        if specific_reason is not None:
            return specific_reason
    return (
        PREPARE_ROUTE_REASONS.get(route_code)
        or outcomes.worker_route_reason(route_code)
        or route_code
    )


def _review_output_row(row: Mapping[str, object], *, reason: str) -> ReviewOutputRow:
    return {
        "host": str(row.get("host", "")),
        "registrable_domain": str(row.get("registrable_domain", "")),
        "route_code": str(row.get("route_code", "")),
        "review_reason": reason,
        "delegation_status": str(row.get("delegation_status", "")),
        "delegation_reason": str(row.get("delegation_reason", "")),
        "host_resolution_status": str(row.get("host_resolution_status", "")),
        "host_resolution_reason": str(row.get("host_resolution_reason", "")),
        "ip_location_status": str(row.get("ip_location_status", "")),
        "ip_location_reason": str(row.get("ip_location_reason", "")),
        "ip_location_policy_status": str(row.get("ip_location_policy_status", "")),
        "ip_location_policy_reason": str(row.get("ip_location_policy_reason", "")),
        "ip_location_provider": str(row.get("ip_location_provider", "")),
    }


def normalize_projected_review_row(row: Mapping[str, object]) -> ReviewOutputRow:
    """Normalize the CSV fields and preserve the already projected review reason."""
    return _review_output_row(row, reason=str(row.get("review_reason", "")))


class ReviewRowProjector:
    """Project raw terminal rows into the review CSV schema."""

    def project(self, row: Mapping[str, object]) -> ReviewOutputRow:
        """Project one raw terminal row into the public review CSV schema."""
        return _review_output_row(row, reason=review_reason_for_row(row))

    def project_many(self, rows: Iterable[Mapping[str, object]]) -> list[ReviewOutputRow]:
        """Project multiple raw terminal rows in input order."""
        return [self.project(row) for row in rows]


def write_projected_review_rows(
    review_path: Path, review_rows: list[ReviewOutputRow]
) -> None:
    """Replace the CSV review output with already-projected rows."""
    review_path.parent.mkdir(parents=True, exist_ok=True)
    with review_path.open("w", encoding="utf-8", newline="") as review_handle:
        writer: csv.DictWriter[str] = csv.DictWriter(
            review_handle,
            fieldnames=REVIEW_OUTPUT_COLUMNS,
            extrasaction="ignore",
            quoting=csv.QUOTE_ALL,
        )
        writer.writeheader()
        for row in sorted(review_rows, key=lambda current: str(current["host"])):
            writer.writerow(row)


def review_row_signature(row: ReviewOutputRow) -> str:
    """Return a deterministic signature for one CSV row."""
    return repr(tuple(row[column] for column in REVIEW_OUTPUT_COLUMNS))
