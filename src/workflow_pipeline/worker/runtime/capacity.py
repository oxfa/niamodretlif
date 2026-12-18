"""Adaptive runtime DNS capacity discovery."""

from __future__ import annotations

import dataclasses
from typing import Any

from workflow_pipeline.worker.delegation.lookup import delegation_stage_dns_profile
from workflow_pipeline.worker.dns_query.endpoints import provider_for_nameserver
from workflow_pipeline.worker.dns_query.lookup import dns_query_coordinator_config
from workflow_pipeline.worker.host_resolution.lookup import host_resolution_dns_profile
from workflow_pipeline.worker.dns_query.query_coordinator import (
    DNSProviderCapacitySnapshot,
    DNSProviderRateLimit,
)
from workflow_pipeline.worker.runtime.adaptive import (
    AdaptiveDNSPressureFlags,
    AdaptiveDNSPressureState,
    AdaptiveDNSProviderCounts,
)
from workflow_pipeline.worker.runtime.dns_factory import RuntimeDNSCheckerFactory
from workflow_pipeline.worker.runtime.loading import RuntimeItemLoader


@dataclasses.dataclass(frozen=True, order=True)
class DNSStageCapacityGroup:
    """One provider-policy group that can constrain worker-local DNS capacity."""

    provider: str
    qps_per_worker: float
    burst: int
    max_pending: int


@dataclasses.dataclass(frozen=True)
class RuntimeDNSCapacityGroups:
    """Provider-policy groups used by adaptive delegation and host resolution."""

    delegation: tuple[DNSStageCapacityGroup, ...]
    host_resolution: tuple[DNSStageCapacityGroup, ...]


def _stage_capacity_groups(
    dns_profile: dict[str, Any],
) -> tuple[DNSStageCapacityGroup, ...]:
    """Return deduped provider-policy groups for one DNS stage profile."""
    query_config = dns_query_coordinator_config(
        query_rate_limit=dns_profile.get("query_rate_limit", {})
    )
    if not query_config.rate_limit_enabled:
        return ()
    resolvers = list(dns_profile.get("resolvers") or [None])
    groups: set[DNSStageCapacityGroup] = set()
    for resolver in resolvers:
        provider = provider_for_nameserver(None if resolver is None else str(resolver))
        limit = query_config.provider_limits.get(provider)
        if limit is None:
            continue
        groups.add(_capacity_group(provider, limit))
    return tuple(sorted(groups))


def _capacity_group(
    provider: str, limit: DNSProviderRateLimit
) -> DNSStageCapacityGroup:
    """Return one immutable provider-policy capacity group."""
    return DNSStageCapacityGroup(
        provider=provider,
        qps_per_worker=float(limit.qps_per_worker),
        burst=int(limit.burst),
        max_pending=int(limit.max_pending),
    )


def discover_dns_capacity_groups(
    loader: RuntimeItemLoader,
) -> RuntimeDNSCapacityGroups:
    """Discover adaptive DNS capacity groups from assigned effective profiles."""
    delegation_groups: set[DNSStageCapacityGroup] = set()
    host_resolution_groups: set[DNSStageCapacityGroup] = set()
    for domain_work in loader.delegation_work_items():
        dns_config = RuntimeDNSCheckerFactory.config_for_delegation_profile(
            domain_work.delegation_profile
        )
        delegation_groups.update(
            _stage_capacity_groups(delegation_stage_dns_profile(dns_config))
        )
        for input_domain in domain_work.items:
            host_profile = input_domain.host_resolution_profile
            if host_profile is None:
                continue
            host_config = RuntimeDNSCheckerFactory.config_for_host_resolution_profile(
                host_profile
            )
            host_resolution_groups.update(
                _stage_capacity_groups(host_resolution_dns_profile(host_config))
            )
    return RuntimeDNSCapacityGroups(
        delegation=tuple(sorted(delegation_groups)),
        host_resolution=tuple(sorted(host_resolution_groups)),
    )


def capacity_state_for_groups(
    groups: tuple[DNSStageCapacityGroup, ...],
    snapshots: tuple[DNSProviderCapacitySnapshot, ...],
) -> AdaptiveDNSPressureState:
    """Return capacity state for one stage's provider-policy groups."""
    if not groups:
        return AdaptiveDNSPressureState(summary="unlimited")
    matched_snapshots = tuple(
        snapshot
        for snapshot in snapshots
        if any(_snapshot_matches_capacity_group(snapshot, group) for group in groups)
    )
    if not matched_snapshots:
        return AdaptiveDNSPressureState(
            flags=AdaptiveDNSPressureFlags(
                stage_pressure=True,
                capacity_available=False,
            ),
            providers=AdaptiveDNSProviderCounts(
                provider_count=len(groups),
                constrained_provider_count=len(groups),
            ),
            usable_parallelism=0,
            summary=f"no_provider_snapshots provider_groups={len(groups)}",
        )
    usable_snapshots = tuple(
        snapshot for snapshot in matched_snapshots if _snapshot_is_usable(snapshot)
    )
    provider_count = len(matched_snapshots)
    usable_provider_count = len(usable_snapshots)
    usable_parallelism = _usable_parallelism(usable_snapshots)
    pressured_provider_count = sum(
        1 for snapshot in matched_snapshots if snapshot.recent_pressure
    )
    constrained_provider_count = provider_count - usable_provider_count
    return AdaptiveDNSPressureState(
        flags=AdaptiveDNSPressureFlags(
            any_provider_pressure=pressured_provider_count > 0,
            stage_pressure=usable_provider_count == 0,
            capacity_available=usable_provider_count > 0,
        ),
        providers=AdaptiveDNSProviderCounts(
            provider_count=provider_count,
            usable_provider_count=usable_provider_count,
            pressured_provider_count=pressured_provider_count,
            constrained_provider_count=constrained_provider_count,
        ),
        usable_parallelism=usable_parallelism,
        summary=_capacity_state_summary(
            snapshots=matched_snapshots,
            usable_provider_count=usable_provider_count,
            usable_parallelism=usable_parallelism,
        ),
    )


def _snapshot_matches_capacity_group(
    snapshot: DNSProviderCapacitySnapshot, group: DNSStageCapacityGroup
) -> bool:
    """Return whether a provider snapshot belongs to one stage capacity group."""
    return (
        snapshot.provider == group.provider
        and snapshot.qps_per_worker == group.qps_per_worker
        and snapshot.burst == group.burst
        and snapshot.max_pending == group.max_pending
    )


def _capacity_snapshot_summary(snapshot: DNSProviderCapacitySnapshot) -> str:
    """Return compact operator text for one provider capacity snapshot."""
    tokens = (
        "unlimited"
        if snapshot.available_tokens is None
        else f"{snapshot.available_tokens:.3f}"
    )
    pending = (
        "unlimited"
        if snapshot.pending_available is None
        else str(snapshot.pending_available)
    )
    return (
        f"{snapshot.provider}:tokens={tokens}:pending={pending}:"
        f"pressure={snapshot.recent_pressure}"
    )


def _snapshot_is_usable(snapshot: DNSProviderCapacitySnapshot) -> bool:
    """Return whether one provider currently has usable query capacity."""
    return _snapshot_has_query_capacity(snapshot) and not snapshot.recent_pressure


def _snapshot_has_query_capacity(snapshot: DNSProviderCapacitySnapshot) -> bool:
    """Return whether one provider has token and pending capacity available."""
    token_available = (
        snapshot.available_tokens is None or snapshot.available_tokens >= 1.0
    )
    pending_available = (
        snapshot.pending_available is None or snapshot.pending_available > 0
    )
    return token_available and pending_available


def _usable_parallelism(
    usable_snapshots: tuple[DNSProviderCapacitySnapshot, ...],
) -> int | None:
    """Return current usable pending slots, or None when any provider is unlimited."""
    if any(snapshot.pending_available is None for snapshot in usable_snapshots):
        return None
    return sum(int(snapshot.pending_available or 0) for snapshot in usable_snapshots)


def _capacity_state_summary(
    *,
    snapshots: tuple[DNSProviderCapacitySnapshot, ...],
    usable_provider_count: int,
    usable_parallelism: int | None,
) -> str:
    """Return stable operator text for one stage capacity state."""
    provider_count = len(snapshots)
    pressured_provider_count = sum(
        1 for snapshot in snapshots if snapshot.recent_pressure
    )
    constrained_provider_count = provider_count - usable_provider_count
    parallelism = "unlimited" if usable_parallelism is None else str(usable_parallelism)
    snapshots_summary = ",".join(
        _capacity_snapshot_summary(snapshot) for snapshot in snapshots
    )
    return (
        f"usable_providers={usable_provider_count}/{provider_count} "
        f"pressured_providers={pressured_provider_count}/{provider_count} "
        f"constrained_providers={constrained_provider_count}/{provider_count} "
        f"usable_parallelism={parallelism} providers={snapshots_summary}"
    )
