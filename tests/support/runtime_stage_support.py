"""Small runtime doubles and DNS outcomes for worker stage tests."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

from workflow_pipeline.worker.delegation.lookup import (
    DelegationDnsEvidence,
    DelegationResult,
    DelegationSoaEvidence,
)
from workflow_pipeline.prepare.sources.parser import DomainEntry
from workflow_pipeline.routing.policies import HostResolutionRoutingPolicy
from workflow_pipeline.worker.output.writer import ResultOutputWriter
from workflow_pipeline.worker.runtime.contracts import (
    CompletedResultEvidence,
    RegistrableDomainResult,
)
from workflow_pipeline.worker.runtime.busy_state import BusyStateRecorder
from workflow_pipeline.worker.runtime.queues import RuntimeQueueSet
from workflow_pipeline.worker.runtime.results import CompletedResultRequest, build_completed_result


def capture_completed_runtime() -> SimpleNamespace:
    """Provide a stage runtime that records terminal requests."""
    requests: list[CompletedResultRequest] = []

    async def put_completed(_queues: RuntimeQueueSet, request: CompletedResultRequest) -> None:
        requests.append(request)

    return SimpleNamespace(
        requests=requests, busy_state=BusyStateRecorder(), put_completed=put_completed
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



def write_filtered_worker_result(writer: ResultOutputWriter, host: str) -> None:
    """Record an actionable root, its filtered input result, and write the sidecars."""
    delegation = actionable_delegation()
    writer.add_root_result(
        RegistrableDomainResult(
            registrable_domain=delegation.domain,
            disposition="actionable",
            delegation_result=delegation,
        )
    )
    writer.add(
        build_completed_result(
            CompletedResultRequest(
                entry=DomainEntry(host, delegation.domain),
                route_transition=HostResolutionRoutingPolicy().skipped(),
                evidence=CompletedResultEvidence(delegation_result=delegation),
            )
        )
    )
    writer.write()


def runtime_stage_settings(adaptive: dict[str, Any]) -> dict[str, Any]:
    """Build worker stage settings with one consumer for each stage."""
    return {
        "stage_concurrency": {
            "minimums": {"delegation": 1, "host_resolution": 1, "ip_location": 1},
            "adaptive": adaptive,
        }
    }
