"""Load source-blind registrable-domain and input-domain assignments for worker runtime."""

from __future__ import annotations

from types import MappingProxyType
from typing import TYPE_CHECKING, Any

from workflow_pipeline.worker.runtime.contracts import (
    AssignedDomain,
    RegistrableDomainWorkItem,
    ParsedInputDomain,
    RuntimeItemPosition,
    RuntimeManualRouting,
)

if TYPE_CHECKING:
    from workflow_pipeline.worker.assignment_manifest import (
        PreparedRuntimeMetadata,
    )


def _freeze_profile_settings(value: Any) -> Any:
    """Freeze the nested objects and arrays of a materialized profile."""
    if isinstance(value, dict):
        return MappingProxyType(
            {key: _freeze_profile_settings(item) for key, item in value.items()}
        )
    if isinstance(value, list):
        return tuple(_freeze_profile_settings(item) for item in value)
    return value


def _optional_profile(profiles: list[Any], index: int | None) -> Any:
    return profiles[index] if index is not None else None


class RuntimeItemLoader:
    """Resolve validated assignments to runtime items with shared profile settings."""

    def __init__(self, *, prepared_metadata: PreparedRuntimeMetadata) -> None:
        profiles = prepared_metadata.profiles
        # Work items share one immutable runtime value per validated profile.
        delegation_profiles = [
            _freeze_profile_settings(profile.model_dump(mode="json"))
            for profile in profiles.delegation
        ]
        host_profiles = [
            _freeze_profile_settings(profile.model_dump(mode="json"))
            for profile in profiles.host_resolution
        ]
        ip_profiles = [
            _freeze_profile_settings(profile.model_dump(mode="json"))
            for profile in profiles.ip_location
        ]
        registrable_domains = prepared_metadata.registrable_domains
        total_domains = sum(
            len(domain_work.input_domains) for domain_work in registrable_domains.values()
        )
        sequence = 0
        self._work_items: list[RegistrableDomainWorkItem] = []
        for registrable_domain, domain_work in sorted(registrable_domains.items()):
            items: list[ParsedInputDomain] = []
            for input_domain, domain in sorted(domain_work.input_domains.items()):
                manual_routing = domain.manual_routing
                items.append(
                    ParsedInputDomain(
                        entry=AssignedDomain(
                            host=input_domain, registrable_domain=registrable_domain
                        ),
                        position=RuntimeItemPosition(
                            sequence=sequence, total=total_domains
                        ),
                        manual_routing=RuntimeManualRouting(
                            manually_selected_for_filtered=(
                                manual_routing.manually_selected_for_filtered
                            ),
                            manually_added=manual_routing.manually_added,
                        ),
                        host_resolution_profile=_optional_profile(
                            host_profiles, domain.host_resolution_profile_id
                        ),
                        ip_location_profile=_optional_profile(
                            ip_profiles, domain.ip_location_profile_id
                        ),
                    )
                )
                sequence += 1

            self._work_items.append(
                RegistrableDomainWorkItem(
                    registrable_domain=registrable_domain,
                    delegation_profile=delegation_profiles[domain_work.delegation_profile_id],
                    items=tuple(items),
                )
            )

    def delegation_work_items(self) -> list[RegistrableDomainWorkItem]:
        """Return one work item for every assigned registrable domain and its input domains."""
        return list(self._work_items)

    def all_input_domains(self) -> list[ParsedInputDomain]:
        """Return every input-domain item in deterministic worker order."""
        return [item for work_item in self._work_items for item in work_item.items]
