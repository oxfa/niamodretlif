"""Prepare-owned source-item records and aggregate lookup collections."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from functools import cached_property
from typing import Any

from workflow_pipeline.prepare.models import PreparedInputSet
from workflow_pipeline.prepare.sources.parser import (
    DomainListParser,
    InputFileFormat,
    ParsedSourceFile,
    ParsedSourceItem,
    ParsedSourceTarget,
)

_BY_INPUT_DOMAIN = "valid_source_items_by_input_domain"
_WITHOUT_REGISTRABLE_DOMAIN = (
    "valid_source_items_without_extractable_registrable_domain"
)
_ADBLOCK_METADATA = "adblock_metadata"


@dataclass
class _SourceRows:
    """Rows and parse facts collected together for one source corpus."""

    items: list[dict[str, Any]] = field(default_factory=list)
    parsed_items: dict[str, ParsedSourceItem] = field(default_factory=dict)
    diagnostics: list[dict[str, Any]] = field(default_factory=list)


@dataclass(frozen=True)
class SourceItemHandoff:
    """Validated in-memory contents for the prepare-to-aggregate source handoff."""

    batch_id: str
    item_records: tuple[dict[str, Any], ...]
    source_metadata: list[dict[str, Any]]
    diagnostic_records: tuple[dict[str, Any], ...]
    parsed_items_by_id: Mapping[str, ParsedSourceItem] = field(default_factory=dict)

    @cached_property
    def index_payload(self) -> dict[str, Any]:
        """Derive lookups from the ordered source records when consumed."""
        by_domain, without_domain, metadata = _index_occurrences(self.item_records)
        return {
            "batch_id": self.batch_id,
            "sources": self.source_metadata,
            _BY_INPUT_DOMAIN: dict(sorted(by_domain.items())),
            _WITHOUT_REGISTRABLE_DOMAIN: without_domain,
            _ADBLOCK_METADATA: metadata,
        }

    @property
    def retained_line_count(self) -> int:
        """Count original lines that carry metadata, a rule, or a valid target."""
        return sum(
            record["is_metadata"]
            or record["no_target_reason"] is not None
            or any(
                association["error_reason"] is None
                for association in record["target_associations"]
            )
            for record in self.item_records
        )

    @property
    def valid_source_hosts(self) -> frozenset[str]:
        """Return error-free source hosts, including suffixes and exclusions."""
        return frozenset(
            association["host"]
            for record in self.item_records
            for association in record["target_associations"]
            if association["error_reason"] is None
        )

    @classmethod
    def build(
        cls,
        *,
        batch_id: str,
        prepared_inputs: PreparedInputSet,
    ) -> SourceItemHandoff:
        """Build indexed source-item records from prepare's parsed source jobs."""
        excluded_hosts = prepared_inputs.excluded_source_hosts
        source_metadata: list[dict[str, Any]] = []
        rows = _SourceRows()

        for source_ordinal, job in enumerate(
            prepared_inputs.sources.jobs_by_id.values()
        ):
            parsed_source_file = prepared_inputs.sources.parsed_files.get(job.source_id)
            if parsed_source_file is None:
                raise ValueError(
                    "prepare parse results are missing for configured source "
                    f"{job.source_id!r}"
                )
            metadata = {
                "source_ordinal": source_ordinal,
                "source_id": job.source_id,
                "source_label": job.input_label,
                "input_format": parsed_source_file.file_format.value,
            }
            source_metadata.append(metadata)
            _compile_source_records(
                batch_id, metadata, parsed_source_file, excluded_hosts, rows
            )

        handoff = cls(
            batch_id=batch_id,
            item_records=tuple(rows.items),
            source_metadata=source_metadata,
            diagnostic_records=tuple(rows.diagnostics),
            parsed_items_by_id=rows.parsed_items,
        )
        validate_source_records(batch_id, source_metadata, rows.items, rows.diagnostics)
        return handoff

    @classmethod
    def from_records(
        cls,
        *,
        batch_id: str,
        sources: list[dict[str, Any]],
        records: list[dict[str, Any]],
        diagnostics: list[dict[str, Any]],
    ) -> SourceItemHandoff:
        """Derive the lookup from structurally validated occurrences."""
        ordered = tuple(
            sorted(
                records,
                key=lambda item: (item["source_ordinal"], item["source_line_number"]),
            )
        )
        return cls(batch_id, ordered, sources, tuple(diagnostics))

    def replay(self, excluded_source_hosts: set[str]) -> SourceItemHandoff:
        return replace(
            self,
            parsed_items_by_id=self.validate_source_semantics(
                excluded_source_hosts=excluded_source_hosts,
            ),
        )

    def validate_source_semantics(
        self,
        *,
        excluded_source_hosts: set[str],
        parser: DomainListParser | None = None,
    ) -> dict[str, ParsedSourceItem]:
        """Verify the carried associations and return the validated parse facts."""
        parser = parser or DomainListParser()
        target_error_diagnostics = Counter(
            (
                diagnostic["source_ordinal"],
                diagnostic["source_line_number"],
                diagnostic["target_ordinal"],
                diagnostic["reason"],
                diagnostic["original_text"],
            )
            for diagnostic in self.diagnostic_records
            if diagnostic["target_ordinal"] is not None
        )
        expected_target_error_diagnostics: list[tuple[int, int, int, str, str]] = []
        parsed_items: dict[str, ParsedSourceItem] = {}
        for record in self.item_records:
            input_format = InputFileFormat(record["input_format"])
            parsed = parser.parse_source_item(
                record["original_text"], file_format=input_format
            )
            if parsed is None or parsed.error_reason is not None:
                raise ValueError(
                    "source-item record does not parse as a valid source item: "
                    f"{record['item_id']}"
                )
            if (
                parsed.item_kind != record["item_kind"]
                or parsed.is_metadata != record["is_metadata"]
            ):
                raise ValueError(
                    f"source-item parse classification mismatch: {record['item_id']}"
                )

            expected_associations: list[dict[str, Any]] = []
            for target_ordinal, target in enumerate(parsed.targets, start=1):
                if target.error_reason is not None:
                    expected_target_error_diagnostics.append(
                        (
                            record["source_ordinal"],
                            record["source_line_number"],
                            target_ordinal,
                            target.error_reason,
                            record["original_text"],
                        )
                    )
                expected_associations.append(
                    {
                        "association_id": (
                            f"{record['item_id']}:target:{target_ordinal}"
                        ),
                        "target_ordinal": target_ordinal,
                        "host": target.host,
                        "registrable_domain": target.registrable_domain,
                        "role": target.role,
                        "error_reason": target.error_reason,
                    }
                )

            actual_associations = [
                {
                    key: association[key]
                    for key in (
                        "association_id",
                        "target_ordinal",
                        "host",
                        "registrable_domain",
                        "role",
                        "error_reason",
                    )
                }
                for association in record["target_associations"]
            ]
            if actual_associations != expected_associations:
                raise ValueError(
                    "source-item target associations do not match parsed strict-PSL "
                    f"targets: {record['item_id']}"
                )
            for association, target in zip(
                record["target_associations"], parsed.targets, strict=True
            ):
                if association["excluded_from_sources"] != (
                    target.host in excluded_source_hosts
                ):
                    raise ValueError(
                        "source-item exclusion decision does not match prepare "
                        f"exclusions: {record['item_id']}"
                    )
            expected_no_target_reason = (
                None if parsed.targets else parsed.no_target_reason
            )
            if record["no_target_reason"] != expected_no_target_reason:
                raise ValueError(
                    f"source-item no-target classification mismatch: {record['item_id']}"
                )
            parsed_items[record["item_id"]] = parsed

        if target_error_diagnostics != Counter(expected_target_error_diagnostics):
            raise ValueError(
                "source-item target errors do not match target diagnostics"
            )
        return parsed_items


def _validate_physical_line(value: Any) -> None:
    if not isinstance(value, str) or (value and value.splitlines() != [value]):
        raise ValueError("source-item original text must be one physical line")


def _index_occurrences(
    records: Iterable[dict[str, Any]],
) -> tuple[
    dict[str, list[dict[str, str]]],
    list[dict[str, Any]],
    list[dict[str, Any]],
]:
    by_domain: dict[str, list[dict[str, str]]] = {}
    without_domain: list[dict[str, Any]] = []
    metadata: list[dict[str, Any]] = []
    for record in records:
        item_id = record["item_id"]
        associations = record["target_associations"]
        if record["is_metadata"]:
            metadata.append({"item_id": item_id, "association_id": None})
        elif not associations:
            without_domain.append(
                {
                    "item_id": item_id,
                    "association_id": None,
                    "reason": record["no_target_reason"],
                }
            )
        for association in associations:
            if (
                association["error_reason"] is not None
                or association["excluded_from_sources"]
            ):
                continue
            reference = {
                "item_id": item_id,
                "association_id": association["association_id"],
            }
            if association["registrable_domain"] is None:
                without_domain.append({**reference, "reason": "public_suffix_only"})
            else:
                by_domain.setdefault(association["host"], []).append(reference)
    return by_domain, without_domain, metadata


def validate_source_records(
    batch_id: str,
    metadata: list[dict[str, Any]],
    records: list[dict[str, Any]],
    diagnostics: list[dict[str, Any]],
) -> None:
    """Check source records without replaying their original text."""
    sources = _validate_sources_metadata(metadata)
    item_ids: set[str] = set()
    for record in records:
        _validate_item_record(record, sources)
        item_id = record["item_id"]
        if item_id in item_ids:
            raise ValueError(f"duplicate source item identity: {item_id}")
        item_ids.add(item_id)
    for diagnostic in diagnostics:
        _validate_diagnostic(diagnostic, batch_id, sources)


def _compile_source_records(
    batch_id: str,
    metadata: dict[str, Any],
    source: ParsedSourceFile,
    excluded_hosts: set[str],
    rows: _SourceRows,
) -> None:
    unsupported = source.file_format in {InputFileFormat.UNKNOWN, InputFileFormat.MIXED}
    for line in source.lines:
        location = {
            **metadata,
            "source_line_number": line.line_number,
            "original_text": line.raw_line,
        }
        if unsupported:
            if not line.is_ignored:
                rows.diagnostics.append(
                    _diagnostic(
                        batch_id,
                        location,
                        f"source_file_format_{source.file_format.value}",
                    )
                )
            continue
        parsed = line.parsed_item
        if parsed is None:
            continue
        if parsed.error_reason is not None:
            rows.diagnostics.append(
                _diagnostic(batch_id, location, parsed.error_reason)
            )
            continue
        item_id = f"{metadata['source_id']}:{line.line_number}"
        associations, errors = _target_rows(
            batch_id, location, item_id, parsed.targets, excluded_hosts
        )
        rows.diagnostics.extend(errors)
        if not (associations or parsed.no_target_reason or parsed.is_metadata):
            continue
        rows.items.append(
            {
                "item_id": item_id,
                **location,
                "item_kind": parsed.item_kind,
                "target_associations": associations,
                "no_target_reason": parsed.no_target_reason,
                "is_metadata": parsed.is_metadata,
            }
        )
        rows.parsed_items[item_id] = parsed


def _target_rows(
    batch_id: str,
    location: dict[str, Any],
    item_id: str,
    targets: tuple[ParsedSourceTarget, ...],
    excluded_hosts: set[str],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    associations: list[dict[str, Any]] = []
    diagnostics: list[dict[str, Any]] = []
    for ordinal, target in enumerate(targets, start=1):
        associations.append(
            {
                "association_id": f"{item_id}:target:{ordinal}",
                "target_ordinal": ordinal,
                "host": target.host,
                "registrable_domain": target.registrable_domain,
                "role": target.role,
                "error_reason": target.error_reason,
                "excluded_from_sources": target.host in excluded_hosts,
            }
        )
        if target.error_reason is not None:
            diagnostics.append(
                _diagnostic(batch_id, location, target.error_reason, ordinal)
            )
    return associations, diagnostics


def _diagnostic(
    batch_id: str,
    location: dict[str, Any],
    reason: str,
    target_ordinal: int | None = None,
) -> dict[str, Any]:
    return {
        "batch_id": batch_id,
        **location,
        "reason": reason,
        "target_ordinal": target_ordinal,
    }


def _validate_sources_metadata(sources: Any) -> list[dict[str, Any]]:
    if not isinstance(sources, list):
        raise ValueError("source-item index sources must be a list")
    source_ids: set[str] = set()
    for ordinal, source in enumerate(sources):
        if (
            not isinstance(source, dict)
            or set(source)
            != {"source_ordinal", "source_id", "source_label", "input_format"}
            or not _is_integer_at_least(source["source_ordinal"], 0)
            or source["source_ordinal"] != ordinal
            or any(
                not isinstance(source.get(key), str) or not source[key]
                for key in ("source_id", "source_label", "input_format")
            )
        ):
            raise ValueError("source-item index contains invalid source metadata")
        source_id = source["source_id"]
        if source_id in source_ids:
            raise ValueError(
                f"source-item index contains duplicate source ID: {source_id}"
            )
        source_ids.add(source_id)
        try:
            InputFileFormat(source["input_format"])
        except ValueError as exc:
            raise ValueError("source-item index contains unknown format") from exc
    return sources


def _is_nonempty_string(value: Any) -> bool:
    return isinstance(value, str) and bool(value)


def _is_integer_at_least(value: Any, minimum: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= minimum


def _matches_source(record: dict[str, Any], sources: list[dict[str, Any]]) -> bool:
    ordinal = record["source_ordinal"]
    return (
        _is_integer_at_least(ordinal, 0)
        and ordinal < len(sources)
        and all(
            record[key] == sources[ordinal][key]
            for key in ("source_id", "source_label", "input_format")
        )
    )


def _validate_item_record(record: Any, sources: list[dict[str, Any]]) -> None:
    fields = {
        "item_id",
        "source_ordinal",
        "source_id",
        "source_label",
        "source_line_number",
        "input_format",
        "original_text",
        "item_kind",
        "target_associations",
        "no_target_reason",
        "is_metadata",
    }
    if not isinstance(record, dict) or set(record) != fields:
        raise ValueError("source-item record has unsupported or missing fields")
    if not _matches_source(record, sources):
        raise ValueError("source-item record source identity mismatch")
    line_number = record["source_line_number"]
    if (
        not _is_integer_at_least(line_number, 1)
        or not _is_nonempty_string(record["item_id"])
        or record["item_id"] != f"{record['source_id']}:{line_number}"
        or not all(
            _is_nonempty_string(record[key])
            for key in ("source_id", "source_label", "input_format", "item_kind")
        )
    ):
        raise ValueError("source-item record has invalid values")
    associations = record["target_associations"]
    reason = record["no_target_reason"]
    if (
        not isinstance(associations, list)
        or not isinstance(record["is_metadata"], bool)
        or (reason is not None and not _is_nonempty_string(reason))
    ):
        raise ValueError("source-item record has invalid values")
    _validate_physical_line(record["original_text"])
    if record["is_metadata"]:
        if (
            record["input_format"] != InputFileFormat.ADBLOCK.value
            or record["item_kind"] != "metadata"
            or associations
            or reason != "format_metadata"
        ):
            raise ValueError("invalid AdBlock metadata source item")
    elif associations and reason is not None:
        raise ValueError("targeted source item cannot have a no-target reason")
    elif not associations and not reason:
        raise ValueError("source item without targets requires a reason")

    target_ordinals: set[int] = set()
    for association in associations:
        ordinal = _validate_target_association(association, record["item_id"])
        if ordinal in target_ordinals:
            raise ValueError("source-item target association has invalid values")
        target_ordinals.add(ordinal)


def _validate_target_association(association: Any, item_id: str) -> int:
    fields = {
        "association_id",
        "target_ordinal",
        "host",
        "registrable_domain",
        "role",
        "error_reason",
        "excluded_from_sources",
    }
    if not isinstance(association, dict) or set(association) != fields:
        raise ValueError("source-item target association has invalid fields")
    ordinal = association["target_ordinal"]
    if (
        not _is_integer_at_least(ordinal, 1)
        or association["association_id"] != f"{item_id}:target:{ordinal}"
        or not _is_nonempty_string(association["host"])
        or not _is_nonempty_string(association["role"])
        or not isinstance(association["excluded_from_sources"], bool)
    ):
        raise ValueError("source-item target association has invalid values")
    root = association["registrable_domain"]
    error = association["error_reason"]
    if root is not None and not _is_nonempty_string(root):
        raise ValueError("source-item target association has invalid values")
    if error is not None and (not _is_nonempty_string(error) or root is not None):
        raise ValueError("source-item target association has invalid values")
    return ordinal


def _validate_diagnostic(
    diagnostic: Any, batch_id: str, sources: list[dict[str, Any]]
) -> None:
    fields = {
        "batch_id",
        "source_ordinal",
        "source_id",
        "source_label",
        "source_line_number",
        "input_format",
        "original_text",
        "reason",
        "target_ordinal",
    }
    if not isinstance(diagnostic, dict) or set(diagnostic) != fields:
        raise ValueError("source-item diagnostic has unsupported or missing fields")
    ordinal = diagnostic["target_ordinal"]
    if (
        diagnostic["batch_id"] != batch_id
        or not _matches_source(diagnostic, sources)
        or not _is_integer_at_least(diagnostic["source_line_number"], 1)
        or not _is_nonempty_string(diagnostic["reason"])
    ):
        raise ValueError("source-item diagnostic identity or values are invalid")
    if ordinal is not None and not _is_integer_at_least(ordinal, 1):
        raise ValueError("source-item diagnostic identity or values are invalid")
    _validate_physical_line(diagnostic["original_text"])
