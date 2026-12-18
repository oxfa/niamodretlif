"""Prepare-step data models."""

from __future__ import annotations

import dataclasses
from typing import Any

from workflow_pipeline.prepare.sources.jobs import SourceJob
from workflow_pipeline.prepare.sources.parser import DomainEntry, ParsedSourceFile
from workflow_pipeline.worker.public_suffix import PublicSuffixSnapshot

MANUALLY_SELECTED_FOR_FILTERED_SOURCE_ID = "manually_selected_for_filtered"
MANUALLY_ADDED_SOURCE_ID = "manually_added"


@dataclasses.dataclass(frozen=True)
class PreparedInputDomainPlan:
    """Effective worker stages and manual routing for one input domain."""

    host: str
    manual_routing: "PreparedManualRouting"
    host_resolution_profile: dict[str, Any] | None = None
    ip_location_profile: dict[str, Any] | None = None


@dataclasses.dataclass(frozen=True)
class PreparedRegistrableDomainPlan:
    """Source-blind worker work beneath one registrable domain."""

    registrable_domain: str
    status: str = "pending"
    delegation_profile: dict[str, Any] = dataclasses.field(default_factory=dict)
    input_domains: dict[str, PreparedInputDomainPlan] = dataclasses.field(
        default_factory=dict
    )

    @property
    def entry_count(self) -> int:
        """Return the unique input-domain count assigned to this registrable domain."""
        return len(self.input_domains)


@dataclasses.dataclass(frozen=True)
class PreparedManualRouting:
    """Explicit manual-input routing state for a prepared host."""

    manually_selected_for_filtered: bool = False
    manually_added: bool = False


@dataclasses.dataclass
class PreparedSources:
    """Source jobs and parsed inputs retained for assignment and aggregate output."""

    jobs_by_id: dict[str, SourceJob]
    parsed_entry_count: int = 0
    entries_by_source: dict[str, list[DomainEntry]] = dataclasses.field(default_factory=dict)
    source_ids_by_host: dict[str, tuple[str, ...]] = dataclasses.field(default_factory=dict)
    parsed_files: dict[str, ParsedSourceFile] = dataclasses.field(default_factory=dict)


@dataclasses.dataclass
class PreparedManualInputs:
    """Manual input facts required when publishing Prepare handoffs."""

    added_entries: dict[str, DomainEntry] = dataclasses.field(default_factory=dict)
    excluded_hosts: set[str] = dataclasses.field(default_factory=set)


@dataclasses.dataclass
class PreparedInputSet:
    """Prepared entries, registrable-domain plans, and Prepare terminal rows."""

    config: dict[str, Any]
    sources: PreparedSources
    manual_routing_by_host: dict[str, PreparedManualRouting]
    registrable_domain_plans: dict[str, PreparedRegistrableDomainPlan]
    preparation_terminal_rows: list[dict[str, Any]]
    public_suffix_snapshot: PublicSuffixSnapshot
    manual_inputs: PreparedManualInputs = dataclasses.field(default_factory=PreparedManualInputs)
