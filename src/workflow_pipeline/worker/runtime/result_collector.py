"""Collect and write source-blind registrable-domain and input-domain worker results."""

from __future__ import annotations

from collections import Counter

from workflow_pipeline.worker.assignment_manifest import PreparedRuntimeMetadata
from workflow_pipeline.worker.runtime.contracts import (
    CompletedInputDomainResult,
    RegistrableDomainResult,
)
from workflow_pipeline.worker.worker_to_aggregate_manifest import (
    DelegationResultRow,
    HostResolutionResultRow,
    IPLocationPolicyRow,
    IPLocationResultRow,
    InputDomainResultRow,
    RegistrableDomainResultRow,
    WorkerDomainResultsEnvelope,
)


class WorkerResultCollector:
    """Collect one outcome per registrable domain and per input domain in a validated assignment."""

    def __init__(self, *, assignment: PreparedRuntimeMetadata) -> None:
        self._assignment = assignment
        self.registrable_domain_results: dict[str, RegistrableDomainResult] = {}
        self.input_domain_results: dict[
            tuple[str, str], CompletedInputDomainResult
        ] = {}
        self.counts: Counter = Counter()

    def add_registrable_domain_result(self, result: RegistrableDomainResult) -> None:
        """Record one registrable-domain DNS disposition."""
        if result.registrable_domain in self.registrable_domain_results:
            raise ValueError(
                f"duplicate registrable-domain result: {result.registrable_domain!r}"
            )
        if result.disposition not in {"actionable", "review", "unactionable"}:
            raise ValueError(f"unsupported registrable-domain disposition {result.disposition!r}")
        self.registrable_domain_results[result.registrable_domain] = result
        self.counts[f"registrable_domain_disposition_{result.disposition}"] += 1

    def add(self, result: CompletedInputDomainResult) -> None:
        """Record one final route for an assigned input domain."""
        input_domain = result.entry.host
        registrable_domain = result.entry.registrable_domain
        if not registrable_domain:
            raise ValueError(
                f"worker input-domain result requires a registrable domain: {input_domain!r}"
            )
        key = (registrable_domain, input_domain)
        if key in self.input_domain_results:
            raise ValueError(f"duplicate input-domain result: {input_domain!r}")
        self.input_domain_results[key] = result
        self.counts[f"route_code_{result.route_code}"] += 1
        self.counts[f"route_{result.route}"] += 1

    def finish(self) -> WorkerDomainResultsEnvelope:
        """Project observed results into the closed handoff schema and verify coverage."""
        registrable_domain_rows = [
            RegistrableDomainResultRow(
                registrable_domain=result.registrable_domain,
                disposition=result.disposition,
                delegation_result=DelegationResultRow.model_validate(
                    result.delegation_result, from_attributes=True
                ),
            )
            for result in sorted(
                self.registrable_domain_results.values(), key=lambda row: row.registrable_domain
            )
        ]
        input_rows = []
        for result in sorted(
            self.input_domain_results.values(),
            key=lambda row: (row.entry.registrable_domain or "", row.entry.host),
        ):
            evidence = result.evidence
            input_rows.append(
                InputDomainResultRow(
                    input_domain=result.entry.host,
                    registrable_domain=result.entry.registrable_domain,
                    route=result.route,
                    route_code=result.route_code,
                    route_reason=result.route_reason,
                    host_resolution_results=[
                        HostResolutionResultRow.model_validate(
                            host_result, from_attributes=True
                        )
                        for host_result in evidence.host_resolution_results
                    ],
                    ip_location_results=[
                        IPLocationResultRow.model_validate(
                            location_result, from_attributes=True
                        )
                        for location_result in evidence.ip_location_results
                    ],
                    ip_location_policy=(
                        IPLocationPolicyRow.model_validate(
                            evidence.ip_location_policy, from_attributes=True
                        )
                        if evidence.ip_location_policy is not None
                        else None
                    ),
                )
            )
        result = WorkerDomainResultsEnvelope(
            registrable_domain_results=registrable_domain_rows, input_domain_results=input_rows
        )
        validate_assignment_coverage(self._assignment, result)
        return result


def validate_assignment_coverage(
    assignment: object,
    result: WorkerDomainResultsEnvelope,
) -> None:
    """Match Worker output to the validated registrable-domain and input-domain pairs."""
    if not isinstance(assignment, PreparedRuntimeMetadata):
        raise TypeError("coverage requires a validated Prepare assignment")
    expected = assignment.validated_input_domains_by_registrable_domain()
    actual_registrable_domains = {
        row.registrable_domain for row in result.registrable_domain_results
    }
    if actual_registrable_domains != expected.keys():
        raise ValueError(
            "worker registrable-domain results do not match assigned registrable domains: "
            f"missing={sorted(expected.keys() - actual_registrable_domains)} "
            f"unexpected={sorted(actual_registrable_domains - expected.keys())}"
        )

    assigned = {
        (registrable_domain, host)
        for registrable_domain, hosts in expected.items()
        for host in hosts
    }
    actual = {
        (row.registrable_domain, row.input_domain)
        for row in result.input_domain_results
    }
    if actual != assigned:
        raise ValueError(
            "worker input-domain results do not match assigned domains: "
            f"missing={sorted(assigned - actual)} unexpected={sorted(actual - assigned)}"
        )
