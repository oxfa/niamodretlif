"""Manual prepare-input loading."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from workflow_pipeline.prepare.sources.parser import DomainEntry, DomainListParser


@dataclass(frozen=True)
class ManualInputSet:
    """Loaded operator entries and the selected file's review label."""

    manually_selected_for_filtered_label: str | None
    manually_selected_for_filtered_entries: dict[str, DomainEntry]
    manually_excluded_from_sources_entries: dict[str, DomainEntry]
    manually_added_entries: dict[str, DomainEntry]


class ManualInputLoader:
    """Load supported operator input files."""

    def __init__(self, *, source_root: Path) -> None:
        self.source_root = source_root

    def _load_file(self, path: Path | None) -> dict[str, DomainEntry]:
        """Load entries from a configured file or return an empty category."""
        if path is None:
            return {}
        if not path.is_file():
            raise ValueError(f"manual input must be a file: {path}")
        parser = DomainListParser()
        entries: dict[str, DomainEntry] = {}
        for entry in parser.process_entries(
            path.read_text(encoding="utf-8").splitlines(keepends=True)
        ):
            entries[entry.host] = entry
        return entries

    def load(self, files: Mapping[str, str]) -> ManualInputSet:
        """Read the configured file for each category and check conflicts."""
        paths = {
            category: self.source_root / file_path for category, file_path in files.items()
        }
        manually_selected_for_filtered_path = paths.get("manually_selected_for_filtered")
        manually_excluded_from_sources_path = paths.get("manually_excluded_from_sources")
        manually_added_path = paths.get("manually_added")
        manually_selected_for_filtered_entries = self._load_file(
            manually_selected_for_filtered_path
        )
        manually_excluded_from_sources_entries = self._load_file(
            manually_excluded_from_sources_path
        )
        manually_added_entries = self._load_file(manually_added_path)
        if set(manually_added_entries) & set(manually_selected_for_filtered_entries):
            raise ValueError(
                f"{manually_added_path} conflicts with manually selected file "
                f"{manually_selected_for_filtered_path}"
            )
        if set(manually_added_entries) & set(manually_excluded_from_sources_entries):
            raise ValueError(
                f"{manually_added_path} conflicts with manually excluded file "
                f"{manually_excluded_from_sources_path}"
            )
        if set(manually_selected_for_filtered_entries) & set(
            manually_excluded_from_sources_entries
        ):
            raise ValueError(
                f"{manually_selected_for_filtered_path} conflicts with manually "
                f"excluded file {manually_excluded_from_sources_path}"
            )
        return ManualInputSet(
            manually_selected_for_filtered_label=files.get("manually_selected_for_filtered"),
            manually_selected_for_filtered_entries=(
                manually_selected_for_filtered_entries
            ),
            manually_excluded_from_sources_entries=(
                manually_excluded_from_sources_entries
            ),
            manually_added_entries=manually_added_entries,
        )
