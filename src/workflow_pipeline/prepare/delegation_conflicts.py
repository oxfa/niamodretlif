"""Shared messages for conflicting delegation settings."""

from __future__ import annotations

from collections.abc import Iterable


def conflicting_delegation_behavior_message(
    registrable_domain: str,
    source_id_values: Iterable[str],
) -> str:
    """Describe conflicting delegation settings for a registrable domain."""
    conflicting_sources = ", ".join(sorted(source_id_values))
    return (
        f"registrable domain {registrable_domain!r} appears in sources with "
        f"different delegation DNS behavior: {conflicting_sources}"
    )
