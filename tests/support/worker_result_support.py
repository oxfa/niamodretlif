"""Canonical worker result payloads shared by handoff tests."""


def actionable_root_row(registrable_domain: str = "example.com") -> dict[str, object]:
    """Build a closed result row for an assignment fixture."""
    return {
        "registrable_domain": registrable_domain,
        "disposition": "actionable",
        "delegation_result": {
            "domain": registrable_domain,
            "dns": {
                "ns_records_exist": True,
                "ns_nodata": False,
                "ns_nxdomain": False,
                "ns_retry_exhausted": False,
                "ns_lookup_error": False,
            },
            "soa": {
                "soa_exists": False,
                "soa_absent": False,
                "soa_retry_exhausted": False,
                "soa_source": "",
            },
            "no_nameservers": False,
            "nameservers": ["ns1.example.com"],
            "from_cache": False,
        },
    }


def filtered_input_row(
    input_domain: str = "example.com",
    registrable_domain: str = "example.com",
) -> dict[str, object]:
    """Build a closed result row for an assignment fixture."""
    return {
        "input_domain": input_domain,
        "registrable_domain": registrable_domain,
        "route": "filtered",
        "route_code": "host_resolution_to_filtered_skipped",
        "route_reason": "host resolution was skipped",
        "host_resolution_results": [],
        "ip_location_results": [],
        "ip_location_policy": None,
    }


def successful_worker_status(batch_id: str, worker_id: str) -> dict[str, object]:
    """Build a complete successful worker status for a result archive."""
    return {
        "batch_id": batch_id,
        "worker_id": worker_id,
        "conclusion": "success",
        "commit_sha_produced": "",
        "timestamps": {
            "started_at": "2026-11-25T00:00:00Z",
            "finished_at": "2026-11-25T00:00:01Z",
        },
        "retry_count": 0,
        "failure_reason": None,
    }
