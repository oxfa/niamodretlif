"""Prepare-step worker assignment owner."""

from __future__ import annotations

import logging
from collections import Counter
from dataclasses import dataclass
from typing import Any, Generic, TypeVar

from workflow_pipeline.prepare.models import (
    PreparedInputSet,
    PreparedRootPlan,
)
from workflow_pipeline.worker.assignment_manifest import (
    PreparedDelegationProfile,
    PreparedDelegationRootWork,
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
class PreparedBatchPlanningInputs:
    """Source-blind root work collected before worker assignment starts."""

    root_plans: dict[str, PreparedRootPlan]


@dataclass(frozen=True)
class WorkerManifestBuildRequest:
    """Inputs needed to build prepare-to-worker manifests for one batch."""

    config_name: str
    public_suffix_snapshot: PublicSuffixSnapshot
    runtime: dict[str, Any]
    worker_ids: list[str]
    worker_root_plans: dict[str, dict[str, PreparedRootPlan]]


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
    """Assign prepared roots to worker-owned runtime bundles."""

    def planning_inputs_from_prepared(
        self, prepared_inputs: PreparedInputSet
    ) -> PreparedBatchPlanningInputs:
        """Project prepared inputs into worker-planning inputs."""
        return PreparedBatchPlanningInputs(
            root_plans=prepared_inputs.root_plans,
        )

    def assign(
        self,
        *,
        planning_inputs: PreparedBatchPlanningInputs,
        worker_ids: list[str],
    ) -> tuple[dict[str, dict[str, PreparedRootPlan]], Counter]:
        """Assign roots atomically by descending unique input-domain work count."""
        worker_root_plans: dict[str, dict[str, PreparedRootPlan]] = {
            worker_id: {} for worker_id in worker_ids
        }
        worker_domain_counts: Counter = Counter()
        if planning_inputs.root_plans and not worker_ids:
            raise ValueError("at least one worker_id is required to assign roots")

        ordered_roots = sorted(
            planning_inputs.root_plans.items(),
            key=lambda item: (-item[1].entry_count, item[0]),
        )
        for registrable_domain, plan in ordered_roots:
            worker_id = min(
                worker_ids,
                key=lambda current_worker_id: (
                    worker_domain_counts[current_worker_id],
                    current_worker_id,
                ),
            )
            worker_root_plans[worker_id][registrable_domain] = plan
            worker_domain_counts[worker_id] += plan.entry_count
            logger.debug(
                "Batch preparation assigned root=%s input_domains=%d worker=%s",
                registrable_domain,
                plan.entry_count,
                worker_id,
            )

        self._log_summary(
            worker_ids=worker_ids,
            worker_root_plans=worker_root_plans,
            worker_domain_counts=worker_domain_counts,
        )
        return worker_root_plans, worker_domain_counts

    def build_worker_manifests(
        self, request: WorkerManifestBuildRequest
    ) -> list[PreparedWorkerManifest]:
        """Return the committed prepare-to-worker manifests for participating workers."""
        manifests: list[PreparedWorkerManifest] = []
        for worker_id in request.worker_ids:
            with use_public_suffix_snapshot(request.public_suffix_snapshot):
                metadata = self._prepared_runtime_metadata_from_assignment(
                    root_plans=request.worker_root_plans[worker_id],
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
        root_plans: dict[str, PreparedRootPlan],
    ) -> PreparedRuntimeMetadata:
        delegation = _ProfileTable(PreparedDelegationProfile)
        host_resolution = _ProfileTable(WorkerRuntimeHostResolutionProfile)
        ip_location = _ProfileTable(WorkerRuntimeIpLocationProfile)
        roots: dict[str, PreparedDelegationRootWork] = {}
        for registrable_domain, plan in sorted(root_plans.items()):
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
            roots[registrable_domain] = PreparedDelegationRootWork(
                delegation_profile_id=delegation_id,
                input_domains=inputs,
            )
        return PreparedRuntimeMetadata(
            profiles=PreparedRuntimeProfiles(
                delegation=delegation.entries,
                host_resolution=host_resolution.entries,
                ip_location=ip_location.entries,
            ),
            delegation_roots=roots,
        )

    def _log_summary(
        self,
        *,
        worker_ids: list[str],
        worker_root_plans: dict[str, dict[str, PreparedRootPlan]],
        worker_domain_counts: Counter,
    ) -> None:
        worker_summaries = [
            {
                "worker_id": worker_id,
                "delegation_root_count": len(worker_root_plans[worker_id]),
                "input_domain_count": worker_domain_counts[worker_id],
            }
            for worker_id in worker_ids
        ]
        logger.debug("Batch preparation worker totals=%s", worker_summaries)
