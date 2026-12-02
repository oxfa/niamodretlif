"""Worker-owned direct data handoffs consumed by aggregate jobs."""

from __future__ import annotations

import json
import math
import os
from collections.abc import Sequence
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Annotated, Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictStr,
    model_validator,
)

from workflow_pipeline.worker.handoff_identity import require_numbered_worker_id
from workflow_pipeline.worker.cache.repository import CacheSnapshot
from workflow_pipeline.worker.delegation.lookup import (
    DelegationDnsEvidence,
    DelegationResult,
    DelegationSoaEvidence,
)
from workflow_pipeline.worker.host_resolution.lookup import (
    HostResolutionAddressEvidence,
    HostResolutionDnsEvidence,
    HostResolutionResult,
    combine_host_resolution_results,
)
from workflow_pipeline.worker.ip_location.providers import (
    IPLocationResult,
    LocationPolicyDecision,
)
from workflow_pipeline.worker.outcomes import WORKER_TERMINAL_OUTCOMES, ResultRoute
from workflow_pipeline.worker.routing import (
    DelegationRoutingPolicy,
    TerminalRouteTransition,
)
from workflow_pipeline.worker.runtime.contracts import (
    AssignedDomain,
    CompletedResultEvidence,
)
from workflow_pipeline.worker.runtime.results import build_worker_result_row


class WorkerAggregateModel(BaseModel):
    """Base worker-to-aggregate data model that rejects unknown fields."""

    model_config = ConfigDict(extra="forbid", frozen=True)


class DelegationDnsEvidenceRow(WorkerAggregateModel):
    """Closed DNS evidence carried by one registrable-domain result."""

    ns_records_exist: StrictBool
    ns_nodata: StrictBool
    ns_nxdomain: StrictBool
    ns_retry_exhausted: StrictBool
    ns_lookup_error: StrictBool


class DelegationSoaEvidenceRow(WorkerAggregateModel):
    """Closed SOA fallback evidence carried by one registrable-domain result."""

    soa_exists: StrictBool
    soa_absent: StrictBool
    soa_retry_exhausted: StrictBool
    soa_source: StrictStr


class DelegationResultRow(WorkerAggregateModel):
    """Existing typed delegation evidence serialized without source identity."""

    domain: StrictStr
    dns: DelegationDnsEvidenceRow
    soa: DelegationSoaEvidenceRow
    no_nameservers: StrictBool
    nameservers: list[StrictStr]
    from_cache: StrictBool

    def to_evidence(self) -> DelegationResult:
        """Restore the delegation evidence used by Worker routing and display."""
        return DelegationResult(
            domain=self.domain,
            dns=DelegationDnsEvidence(**self.dns.model_dump()),
            soa=DelegationSoaEvidence(**self.soa.model_dump()),
            no_nameservers=self.no_nameservers,
            nameservers=list(self.nameservers),
            from_cache=self.from_cache,
        )


class RegistrableDomainResultRow(WorkerAggregateModel):
    """One root-level delegation disposition and its typed evidence."""

    registrable_domain: StrictStr
    disposition: Literal["actionable", "review", "unactionable"]
    delegation_result: DelegationResultRow

    @model_validator(mode="after")
    def _validate_disposition(self) -> "RegistrableDomainResultRow":
        if self.delegation_result.domain != self.registrable_domain:
            raise ValueError("delegation result domain must equal its registrable root")
        transition = DelegationRoutingPolicy().for_result(
            self.delegation_result.to_evidence()
        )
        expected = (
            "actionable"
            if not isinstance(transition, TerminalRouteTransition)
            else transition.route
        )
        if self.disposition != expected:
            raise ValueError("root disposition does not match delegation evidence")
        return self


class HostResolutionDnsEvidenceRow(WorkerAggregateModel):
    """Closed DNS flags for one exact host-resolution query."""

    a_exists: StrictBool
    a_nodata: StrictBool
    a_nxdomain: StrictBool
    a_timeout: StrictBool
    a_servfail: StrictBool


class HostResolutionAddressEvidenceRow(WorkerAggregateModel):
    """Closed address data for one exact host-resolution query."""

    canonical_name: StrictStr | None
    ipv4_addresses: list[StrictStr]
    ipv6_addresses: list[StrictStr]


class HostResolutionResultRow(WorkerAggregateModel):
    """One selected DNS-name result, attributed to the input-domain row."""

    host: StrictStr
    dns: HostResolutionDnsEvidenceRow
    addresses: HostResolutionAddressEvidenceRow
    from_cache: StrictBool
    detail: StrictStr

    def to_evidence(self) -> HostResolutionResult:
        """Restore the result of a single exact host-resolution lookup."""
        return HostResolutionResult(
            host=self.host,
            dns=HostResolutionDnsEvidence(**self.dns.model_dump()),
            addresses=HostResolutionAddressEvidence(**self.addresses.model_dump()),
            from_cache=self.from_cache,
            detail=self.detail,
        )


class IPLocationResultRow(WorkerAggregateModel):
    """Closed IP-location evidence for one resolved address."""

    ip: StrictStr
    provider: StrictStr
    country_code: StrictStr
    region_code: StrictStr
    region_name: StrictStr
    status: StrictStr
    failure_reason: StrictStr


class IPLocationPolicyRow(WorkerAggregateModel):
    """Closed per-domain IP-location policy evidence."""

    status: StrictStr
    reason: StrictStr
    matched_ips: list[StrictStr]
    rejected_ips: list[StrictStr]


class InputDomainResultRow(WorkerAggregateModel):
    """One final source-blind route for an assigned input domain."""

    input_domain: StrictStr
    registrable_domain: StrictStr
    route: ResultRoute
    route_code: StrictStr
    route_reason: StrictStr
    host_resolution_results: list[HostResolutionResultRow]
    ip_location_results: list[IPLocationResultRow]
    ip_location_policy: IPLocationPolicyRow | None

    @model_validator(mode="after")
    def _validate_route(self) -> "InputDomainResultRow":
        outcome = WORKER_TERMINAL_OUTCOMES.get(self.route_code)
        if outcome is None or self.route != outcome[0]:
            raise ValueError(
                "input-domain route does not match its terminal route code"
            )
        if self.route_reason != outcome[1]:
            raise ValueError("input-domain route reason does not match its route code")
        return self


class WorkerDomainResultsEnvelope(WorkerAggregateModel):
    """Two closed result collections in the existing worker result handoff."""

    registrable_domain_results: list[RegistrableDomainResultRow]
    input_domain_results: list[InputDomainResultRow]


class WorkerAggregateManifest(WorkerAggregateModel):
    """One terminal Worker result, with an optional cache on success."""

    worker_id: StrictStr
    conclusion: Literal["success", "failure"]
    public_suffix_snapshot_sha256: Annotated[
        StrictStr, Field(min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$")
    ]
    registrable_domain_results: list[RegistrableDomainResultRow] = Field(
        default_factory=list
    )
    input_domain_results: list[InputDomainResultRow] = Field(default_factory=list)
    cache: CacheSnapshot | None = None
    failure_reason: StrictStr | None = None

    @model_validator(mode="after")
    def _validate_conclusion(self) -> "WorkerAggregateManifest":
        identity = {"worker_id", "conclusion", "public_suffix_snapshot_sha256"}
        if self.conclusion == "failure":
            if self.model_fields_set != identity | {"failure_reason"} or not (
                self.failure_reason and self.failure_reason.strip()
            ):
                raise ValueError(
                    "failed worker result requires only its identity, PSL digest and failure reason"
                )
        else:
            if self.model_fields_set != identity | {
                "registrable_domain_results",
                "input_domain_results",
                "cache",
            }:
                raise ValueError(
                    "successful worker result requires typed outcomes and a cache field"
                )
            validate_worker_result_bundle(
                registrable_domain_results=self.registrable_domain_results,
                input_domain_results=self.input_domain_results,
            )
        return self


def worker_review_facts(manifest: WorkerAggregateManifest) -> list[dict[str, Any]]:
    """Derive review facts from a Worker's typed outcomes."""
    delegation_by_root = {
        root.registrable_domain: root.delegation_result.to_evidence()
        for root in manifest.registrable_domain_results
    }
    projected: list[dict[str, Any]] = []
    for result in manifest.input_domain_results:
        if result.route != "review":
            continue
        host_results = [row.to_evidence() for row in result.host_resolution_results]
        ip_policy = result.ip_location_policy
        evidence = CompletedResultEvidence(
            delegation_result=delegation_by_root[result.registrable_domain],
            host_resolution_results=host_results,
            host_resolution_result=(
                combine_host_resolution_results(result.input_domain, host_results)
                if host_results
                else None
            ),
            ip_location_results=[
                IPLocationResult(**row.model_dump())
                for row in result.ip_location_results
            ],
            ip_location_policy=(
                LocationPolicyDecision(**ip_policy.model_dump())
                if ip_policy is not None
                else None
            ),
        )
        projected.append(
            build_worker_result_row(
                entry=AssignedDomain(result.input_domain, result.registrable_domain),
                route=result.route,
                route_code=result.route_code,
                route_reason=result.route_reason,
                evidence=evidence,
            )
        )
    return projected


def validate_worker_result_bundle(
    *,
    registrable_domain_results: Sequence[RegistrableDomainResultRow],
    input_domain_results: Sequence[InputDomainResultRow],
) -> None:
    """Require unique results, same-bundle root coverage, and exact terminal fanout."""
    policy = DelegationRoutingPolicy()
    transitions = {
        root.registrable_domain: policy.for_result(root.delegation_result.to_evidence())
        for root in registrable_domain_results
    }
    if len(transitions) != len(registrable_domain_results):
        raise ValueError("worker registrable-domain results contain duplicates")

    seen_inputs: set[str] = set()
    seen_roots: set[str] = set()
    for result in input_domain_results:
        if result.input_domain in seen_inputs:
            raise ValueError("worker input-domain results contain duplicates")
        seen_inputs.add(result.input_domain)
        transition = transitions.get(result.registrable_domain)
        if transition is None:
            raise ValueError(
                f"worker input domain {result.input_domain!r} has no delegation result "
                f"in its worker bundle for {result.registrable_domain!r}"
            )
        seen_roots.add(result.registrable_domain)
        if not isinstance(transition, TerminalRouteTransition):
            continue
        if (result.route, result.route_code, result.route_reason) != (
            transition.route,
            transition.route_code,
            transition.route_reason,
        ):
            raise ValueError(
                "worker input-domain route does not follow its terminal root outcome: "
                f"{result.input_domain!r} expected {transition.route_code!r}"
            )
        if (
            result.host_resolution_results
            or result.ip_location_results
            or result.ip_location_policy is not None
        ):
            raise ValueError(
                f"worker input domain {result.input_domain!r} has downstream evidence "
                "after terminal delegation"
            )

    missing_inputs = sorted(transitions.keys() - seen_roots)
    if missing_inputs:
        raise ValueError(
            "worker delegation result has no input-domain results in its worker bundle: "
            f"{missing_inputs}"
        )


def worker_aggregate_handoff_name(worker_id: str) -> str:
    require_numbered_worker_id(worker_id)
    return f"{worker_id}-to-aggregate.json"


def _validate_worker_document(
    payload: Any,
    *,
    worker_id: str,
) -> WorkerAggregateManifest:
    if not isinstance(payload, dict) or payload.get("worker_id") != worker_id:
        raise ValueError("worker result identity mismatch")
    return WorkerAggregateManifest.model_validate(payload)


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"invalid JSON constant {value}")


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON object key {key!r}")
        result[key] = value
    return result


def _finite_json_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError(f"nonfinite JSON number {value}")
    return number


def load_worker_aggregate_manifest(
    path: Path,
    *,
    worker_id: str,
) -> WorkerAggregateManifest:
    try:
        with path.open(encoding="utf-8") as handle:
            payload = json.load(
                handle,
                object_pairs_hook=_unique_json_object,
                parse_float=_finite_json_float,
                parse_constant=_reject_json_constant,
            )
    except (OSError, RecursionError, ValueError) as exc:
        raise ValueError(f"unable to read JSON handoff {path}: {exc}") from exc
    return _validate_worker_document(
        payload,
        worker_id=worker_id,
    )


def write_worker_aggregate_manifest(
    manifest: WorkerAggregateManifest, path: Path
) -> Path:
    """Publish the terminal result to the supplied file."""
    payload = manifest.model_dump(mode="json", exclude_unset=True)
    path.parent.mkdir(parents=True, exist_ok=True)
    handle = NamedTemporaryFile(
        mode="w", encoding="utf-8", newline="\n", dir=path.parent, delete=False
    )
    temporary = Path(handle.name)
    try:
        with handle:
            json.dump(
                payload,
                handle,
                ensure_ascii=False,
                allow_nan=False,
                sort_keys=True,
                separators=(",", ":"),
            )
            handle.write("\n")
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)
    return path
