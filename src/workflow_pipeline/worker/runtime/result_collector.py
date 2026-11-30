"""Collect and write source-blind root and input-domain worker results."""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict
from typing import TYPE_CHECKING, Any

from workflow_pipeline.prepare.prepare_to_worker_manifest import PreparedRuntimeMetadata
from workflow_pipeline.worker.worker_to_aggregate_manifest import (
    WorkerDomainResultsEnvelope,
)

if TYPE_CHECKING:
    from workflow_pipeline.worker.runtime.contracts import (
        CompletedInputDomainResult,
        RegistrableDomainResult,
    )


def _json_value(value: Any) -> Any:
    """Return JSON-compatible values from nested runtime evidence dataclasses."""
    if hasattr(value, "__dataclass_fields__"):
        return asdict(value)
    if isinstance(value, dict):
        return {key: _json_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_value(item) for item in value]
    return value


class WorkerResultCollector:
    """Collect one outcome for each root and input in a validated assignment."""

    def __init__(self, *, assignment: PreparedRuntimeMetadata) -> None:
        self._assignment = assignment
        self.root_results: dict[str, RegistrableDomainResult] = {}
        self.input_domain_results: dict[
            tuple[str, str], CompletedInputDomainResult
        ] = {}
        self.counts: Counter = Counter()

    def add_root_result(self, result: RegistrableDomainResult) -> None:
        """Record one registrable-domain DNS disposition."""
        if result.registrable_domain in self.root_results:
            raise ValueError(
                f"duplicate registrable-domain result: {result.registrable_domain!r}"
            )
        if result.disposition not in {"actionable", "review", "unactionable"}:
            raise ValueError(f"unsupported root disposition {result.disposition!r}")
        self.root_results[result.registrable_domain] = result
        self.counts[f"registrable_domain_disposition_{result.disposition}"] += 1

    def add(self, result: CompletedInputDomainResult) -> None:
        """Record one final route for an assigned input domain."""
        input_domain = result.entry.host
        registrable_domain = result.entry.registrable_domain
        if not registrable_domain:
            raise ValueError(
                f"worker input-domain result requires a registrable root: {input_domain!r}"
            )
        key = (registrable_domain, input_domain)
        if key in self.input_domain_results:
            raise ValueError(f"duplicate input-domain result: {input_domain!r}")
        self.input_domain_results[key] = result
        self.counts[f"route_code_{result.route_code.value}"] += 1
        self.counts[f"route_{result.route}"] += 1

    def _result_envelope(self) -> dict[str, Any]:
        """Return the canonical two-collection worker result payload."""
        root_rows = [
            {
                "registrable_domain": result.registrable_domain,
                "disposition": result.disposition,
                "delegation_result": _json_value(result.delegation_result),
            }
            for result in sorted(
                self.root_results.values(), key=lambda row: row.registrable_domain
            )
        ]
        input_rows = []
        for result in sorted(
            self.input_domain_results.values(),
            key=lambda row: (row.entry.registrable_domain or "", row.entry.host),
        ):
            evidence = result.evidence
            input_rows.append(
                {
                    "input_domain": result.entry.host,
                    "registrable_domain": result.entry.registrable_domain,
                    "route": result.route,
                    "route_code": result.route_code.value,
                    "route_reason": result.route_reason,
                    "host_resolution_results": [
                        _json_value(host_result)
                        for host_result in evidence.host_resolution_results
                    ],
                    "ip_location_results": [
                        _json_value(location_result)
                        for location_result in evidence.ip_location_results
                    ],
                    "ip_location_policy": (
                        _json_value(evidence.ip_location_policy)
                        if evidence.ip_location_policy is not None
                        else None
                    ),
                }
            )
        return {
            "registrable_domain_results": root_rows,
            "input_domain_results": input_rows,
        }

    def finish(self) -> WorkerDomainResultsEnvelope:
        result = WorkerDomainResultsEnvelope.model_validate(self._result_envelope())
        validate_assignment_coverage(self._assignment, result)
        return result


def validate_assignment_coverage(
    assignment: PreparedRuntimeMetadata,
    result: WorkerDomainResultsEnvelope,
) -> None:
    """Match Worker output to the exact root and host pairs in its validated assignment."""
    if not isinstance(assignment, PreparedRuntimeMetadata):
        raise TypeError("coverage requires a validated Prepare assignment")
    expected = assignment.validated_input_domains_by_root()
    actual_roots = {row.registrable_domain for row in result.registrable_domain_results}
    if actual_roots != expected.keys():
        raise ValueError(
            "worker registrable-domain results do not match assigned roots: "
            f"missing={sorted(expected.keys() - actual_roots)} "
            f"unexpected={sorted(actual_roots - expected.keys())}"
        )

    assigned = {(root, host) for root, hosts in expected.items() for host in hosts}
    actual = {
        (row.registrable_domain, row.input_domain)
        for row in result.input_domain_results
    }
    if actual != assigned:
        raise ValueError(
            "worker input-domain results do not match assigned domains: "
            f"missing={sorted(assigned - actual)} unexpected={sorted(actual - assigned)}"
        )
