"""Small runtime doubles and DNS outcomes for worker stage tests."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

from workflow_pipeline.worker.assignment_manifest import PreparedRuntimeMetadata
from workflow_pipeline.worker.config import WorkerSourceSettings
from workflow_pipeline.worker.delegation.lookup import (
    DelegationDnsEvidence,
    DelegationResult,
    DelegationSoaEvidence,
)
from workflow_pipeline.worker.profiles import effective_delegation_profile
from workflow_pipeline.worker.routing import HostResolutionRoutingPolicy
from workflow_pipeline.worker.runtime.busy_state import BusyStateRecorder
from workflow_pipeline.worker.runtime.contracts import (
    AssignedDomain,
    CompletedResultEvidence,
    RegistrableDomainResult,
)
from workflow_pipeline.worker.runtime.queues import RuntimeQueueSet
from workflow_pipeline.worker.runtime.result_collector import WorkerResultCollector
from workflow_pipeline.worker.runtime.results import (
    CompletedResultRequest,
    build_completed_result,
)


def validated_worker_assignment(
    domains_by_registrable_domain: dict[str, set[str]],
) -> PreparedRuntimeMetadata:
    """Build a registrable-domain assignment fixture through Prepare's assignment validation."""
    settings = WorkerSourceSettings().effective_payload(source_id="fixture")
    return PreparedRuntimeMetadata.model_validate(
        {
            "profiles": {
                "delegation": [effective_delegation_profile(settings)]
                if domains_by_registrable_domain
                else [],
                "host_resolution": [],
                "ip_location": [],
            },
            "registrable_domains": {
                registrable_domain: {
                    "delegation_profile_id": 0,
                    "input_domains": {
                        host: {
                            "manual_routing": {
                                "manually_selected_for_filtered": False,
                                "manually_added": False,
                            },
                        }
                        for host in sorted(hosts)
                    },
                }
                for registrable_domain, hosts in domains_by_registrable_domain.items()
            },
        }
    )


def capture_completed_runtime() -> SimpleNamespace:
    """Provide a stage runtime that records terminal requests."""
    requests: list[CompletedResultRequest] = []

    async def put_completed(_queues: RuntimeQueueSet, request: CompletedResultRequest) -> None:
        requests.append(request)

    return SimpleNamespace(
        requests=requests, busy_state=BusyStateRecorder(), put_completed=put_completed
    )


async def lookup_actionable_delegation(
    _checker: Any, domain: str, **_kwargs: Any,
) -> DelegationResult:
    """Return an actionable delegation for an offline worker invocation."""
    return DelegationResult(
        domain=domain,
        dns=DelegationDnsEvidence(ns_records_exist=True),
        nameservers=["ns.example.com"],
    )


def actionable_delegation() -> DelegationResult:
    """Return one successful delegation outcome suitable for fan-out."""
    return DelegationResult(
        domain="example.com",
        dns=DelegationDnsEvidence(ns_records_exist=True),
        soa=DelegationSoaEvidence(),
        nameservers=["ns1.example.com"],
    )


def review_delegation() -> DelegationResult:
    """Return one delegation outcome routed to review."""
    return DelegationResult(
        domain="example.com",
        dns=DelegationDnsEvidence(ns_lookup_error=True),
        soa=DelegationSoaEvidence(),
    )



def collect_filtered_worker_result(writer: WorkerResultCollector, host: str) -> None:
    """Record an actionable registrable domain and its filtered input result."""
    delegation = actionable_delegation()
    writer.add_registrable_domain_result(
        RegistrableDomainResult(
            registrable_domain=delegation.domain,
            disposition="actionable",
            delegation_result=delegation,
        )
    )
    writer.add(
        build_completed_result(
            CompletedResultRequest(
                entry=AssignedDomain(host, delegation.domain),
                route_transition=HostResolutionRoutingPolicy().skipped(),
                evidence=CompletedResultEvidence(delegation_result=delegation),
            )
        )
    )


def runtime_stage_settings(adaptive: dict[str, Any]) -> dict[str, Any]:
    """Build worker stage settings with one consumer for each stage."""
    return {
        "stage_concurrency": {
            "minimums": {"delegation": 1, "host_resolution": 1, "ip_location": 1},
            "adaptive": adaptive,
        }
    }
