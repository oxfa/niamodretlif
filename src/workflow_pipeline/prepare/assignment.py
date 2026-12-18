"""Prepare-step worker assignment owner."""

from __future__ import annotations

import logging
from collections import Counter
from dataclasses import dataclass
from typing import Any, Generic, TypeVar

from workflow_pipeline.prepare.assignment_balance import balance_registrable_domains
from workflow_pipeline.prepare.models import (
    PreparedInputSet,
    PreparedRegistrableDomainPlan,
)
from workflow_pipeline.worker.assignment_manifest import (
    PreparedDelegationProfile,
    PreparedRegistrableDomainWork,
    PreparedInputDomainWork,
    PreparedManualRoutingProfile,
    PreparedRuntimeMetadata,
    PreparedRuntimeProfiles,
    PrepareWorkerManifest,
    PrepareWorkerModel,
    WorkerRuntimeHostResolutionProfile,
    WorkerRuntimeIpLocationProfile,
    WorkerRuntimeSpec,
    profile_value_key,
)
from workflow_pipeline.worker.public_suffix import (
    PublicSuffixSnapshot,
    use_public_suffix_snapshot,
)

logger = logging.getLogger(__name__)


@dataclass
class PreparedWorkerManifest:
    """One committed prepare-to-worker manifest written by the prepare step."""

    worker_id: str
    manifest: PrepareWorkerManifest


@dataclass(frozen=True)
class WorkerPlanningInputs:
    """Source-blind registrable-domain plans for worker assignment."""

    registrable_domain_plans: dict[str, PreparedRegistrableDomainPlan]


@dataclass(frozen=True)
class WorkerManifestBuildRequest:
    """Inputs needed to build prepare-to-worker manifests for one run."""

    config_name: str
    public_suffix_snapshot: PublicSuffixSnapshot
    runtime: dict[str, Any]
    worker_ids: list[str]
    worker_registrable_domain_plans: dict[str, dict[str, PreparedRegistrableDomainPlan]]


_ProfileT = TypeVar("_ProfileT", bound=PrepareWorkerModel)


class _ProfileTable(Generic[_ProfileT]):
    """Assign indices by first occurrence of each normalized profile."""

    def __init__(self, model: type[_ProfileT]) -> None:
        self.model = model
        self._entries: list[_ProfileT] = []
        self._indices: dict[str, int] = {}

    @property
    def entries(self) -> list[_ProfileT]:
        """Return the ordered profiles without exposing the index's backing list."""
        return self._entries.copy()

    def index_for(self, value: dict[str, Any]) -> int:
        """Return the stable index for an effective stage profile."""
        profile = self.model.model_validate(value)
        key = profile_value_key(profile)
        index = self._indices.get(key)
        if index is None:
            index = len(self._entries)
            self._indices[key] = index
            self._entries.append(profile)
        return index


class WorkerAssignmentPlanner:
    """Assign each registrable domain and its input domains to one worker."""

    def planning_inputs_from_prepared(
        self, prepared_inputs: PreparedInputSet
    ) -> WorkerPlanningInputs:
        """Project prepared inputs into worker-planning inputs."""
        return WorkerPlanningInputs(
            registrable_domain_plans=prepared_inputs.registrable_domain_plans,
        )

    def assign(
        self,
        *,
        planning_inputs: WorkerPlanningInputs,
        worker_ids: list[str],
    ) -> tuple[dict[str, dict[str, PreparedRegistrableDomainPlan]], Counter[str]]:
        """Balance input and registrable-domain counts with proportional TLD shares."""
        workers: dict[str, dict[str, PreparedRegistrableDomainPlan]] = {
            worker_id: {} for worker_id in worker_ids
        }
        worker_domain_counts: Counter[str] = Counter()
        plans = planning_inputs.registrable_domain_plans
        if not plans:
            return workers, worker_domain_counts
        if not workers:
            raise ValueError("at least one worker_id is required to assign registrable domains")

        input_counts = {domain: plan.entry_count for domain, plan in plans.items()}
        assignments = balance_registrable_domains(input_counts, len(workers))
        for worker_id, domains in zip(sorted(workers), assignments, strict=True):
            if not domains:
                continue
            workers[worker_id] = {domain: plans[domain] for domain in domains}
            worker_domain_counts[worker_id] = sum(input_counts[domain] for domain in domains)
            for domain in domains:
                logger.debug(
                    "Run preparation assigned registrable_domain=%s input_domains=%d worker=%s",
                    domain, input_counts[domain], worker_id,
                )

        self._log_summary(
            worker_registrable_domain_plans=workers,
            worker_domain_counts=worker_domain_counts,
            input_counts=input_counts,
        )
        return workers, worker_domain_counts

    def build_worker_manifests(
        self, request: WorkerManifestBuildRequest
    ) -> list[PreparedWorkerManifest]:
        """Build the Prepare handoff models for the configured Workers."""
        manifests: list[PreparedWorkerManifest] = []
        for worker_id in request.worker_ids:
            with use_public_suffix_snapshot(request.public_suffix_snapshot):
                metadata = self._prepared_runtime_metadata_from_assignment(
                    registrable_domain_plans=request.worker_registrable_domain_plans[worker_id],
                )
            manifests.append(
                PreparedWorkerManifest(
                    worker_id=worker_id,
                    manifest=PrepareWorkerManifest(
                        worker_id=worker_id,
                        public_suffix_snapshot=request.public_suffix_snapshot,
                        runtime_spec=WorkerRuntimeSpec.model_validate(
                            {
                                "config_name": request.config_name,
                                "runtime": request.runtime,
                            }
                        ),
                        prepared_metadata=metadata,
                    ),
                )
            )
        return manifests

    def _prepared_runtime_metadata_from_assignment(
        self,
        *,
        registrable_domain_plans: dict[str, PreparedRegistrableDomainPlan],
    ) -> PreparedRuntimeMetadata:
        delegation = _ProfileTable(PreparedDelegationProfile)
        host_resolution = _ProfileTable(WorkerRuntimeHostResolutionProfile)
        ip_location = _ProfileTable(WorkerRuntimeIpLocationProfile)
        registrable_domains: dict[str, PreparedRegistrableDomainWork] = {}
        for registrable_domain, plan in sorted(registrable_domain_plans.items()):
            delegation_id = delegation.index_for(plan.delegation_profile)
            inputs: dict[str, PreparedInputDomainWork] = {}
            for input_domain, work in sorted(plan.input_domains.items()):
                payload: dict[str, Any] = {
                    "manual_routing": PreparedManualRoutingProfile(
                        manually_selected_for_filtered=(
                            work.manual_routing.manually_selected_for_filtered
                        ),
                        manually_added=work.manual_routing.manually_added,
                    ),
                }
                if work.host_resolution_profile is not None:
                    payload["host_resolution_profile_id"] = host_resolution.index_for(
                        work.host_resolution_profile
                    )
                if work.ip_location_profile is not None:
                    payload["ip_location_profile_id"] = ip_location.index_for(
                        work.ip_location_profile
                    )
                inputs[input_domain] = PreparedInputDomainWork.model_validate(payload)
            registrable_domains[registrable_domain] = PreparedRegistrableDomainWork(
                delegation_profile_id=delegation_id,
                input_domains=inputs,
            )
        return PreparedRuntimeMetadata(
            profiles=PreparedRuntimeProfiles(
                delegation=delegation.entries,
                host_resolution=host_resolution.entries,
                ip_location=ip_location.entries,
            ),
            registrable_domains=registrable_domains,
        )

    def _log_summary(
        self,
        *,
        worker_registrable_domain_plans: dict[str, dict[str, PreparedRegistrableDomainPlan]],
        worker_domain_counts: Counter[str],
        input_counts: dict[str, int],
    ) -> None:
        worker_ids = sorted(worker_registrable_domain_plans)
        registrable_totals = [len(worker_registrable_domain_plans[w]) for w in worker_ids]
        input_totals = [worker_domain_counts[w] for w in worker_ids]
        largest = min(input_counts, key=lambda domain: (-input_counts[domain], domain))
        mean_registrable = len(input_counts) / len(worker_ids)
        mean_input = sum(input_totals) / len(worker_ids)
        worst_deviation = max(
            abs(value - mean) / mean
            for values, mean in ((registrable_totals, mean_registrable), (input_totals, mean_input))
            for value in values
        )
        logger.info(
            "Run preparation balance registrable_domains_per_worker=%d..%d "
            "input_domains_per_worker=%d..%d worst_relative_deviation_pct=%.2f "
            "largest_registrable_domain=%s largest_group_input_domains=%d "
            "min_input_domains_at_even_registrable_count=%d",
            min(registrable_totals), max(registrable_totals), min(input_totals), max(input_totals),
            worst_deviation * 100, largest, input_counts[largest],
            input_counts[largest] + max(1, len(input_counts) // len(worker_ids)) - 1,
        )
        worker_summaries = [
            {
                "worker_id": worker_id,
                "registrable_domain_count": len(worker_registrable_domain_plans[worker_id]),
                "input_domain_count": worker_domain_counts[worker_id],
            }
            for worker_id in worker_ids
        ]
        logger.debug("Run preparation worker totals=%s", worker_summaries)
