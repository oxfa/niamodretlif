"""Prepare-owned manifests consumed by aggregate jobs."""

from __future__ import annotations

import json
import math
import os
from collections.abc import Iterable
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictStr,
    TypeAdapter,
    ValidationError,
    field_validator,
    model_validator,
    with_config,
)
from typing_extensions import TypedDict

from workflow_pipeline.prepare.output_config import validate_unique_output_paths
from workflow_pipeline.worker.handoff_identity import CONFIG_NAMESPACE_PATTERN
from workflow_pipeline.prepare.source_items import (
    SourceItemHandoff,
    validate_source_records,
)
from workflow_pipeline.prepare.sources.parser import DomainListParser
from workflow_pipeline.worker.public_suffix import PublicSuffixSnapshot, use_public_suffix_snapshot


def _validate_publish_path(value: str, *, field_name: str) -> str:
    """Validate a repo-relative publish path stored in the aggregate manifest."""
    normalized_value = value.strip()
    path = Path(normalized_value)
    if (
        not normalized_value
        or normalized_value == "."
        or normalized_value.endswith("/")
        or "\\" in normalized_value
    ):
        raise ValueError(f"{field_name} must be a safe relative publish path")
    if path.is_absolute() or ".." in path.parts:
        raise ValueError(f"{field_name} must be a safe relative publish path")
    return path.as_posix()


class PrepareAggregateModel(BaseModel):
    """Base prepare-to-aggregate manifest model that rejects unknown fields."""

    model_config = ConfigDict(extra="forbid", frozen=True)


class FilteredOutputSpec(PrepareAggregateModel):
    """One filtered output path and its rendered line format."""

    path: str
    format: Literal["plain", "hosts", "adblock"]

    @field_validator("path")
    @classmethod
    def _validate_path(cls, value: str) -> str:
        return _validate_publish_path(value, field_name="filtered[].path")


class ManuallyAddedDomain(PrepareAggregateModel):
    """Unmatched manual host emitted separately from configured source records."""

    host: str
    registrable_domain: str | None


class AggregateOutputSpec(PrepareAggregateModel):
    """Filtered, unactionable, and review paths relative to the publish directory."""

    filtered: list[FilteredOutputSpec] = Field(min_length=1)
    unactionable: str
    review: str

    @field_validator("unactionable", "review")
    @classmethod
    def _validate_publish_paths(cls, value: str, info: Any) -> str:
        return _validate_publish_path(
            value,
            field_name=f"output.{info.field_name}",
        )

    @model_validator(mode="after")
    def _validate_output_paths(self) -> "AggregateOutputSpec":
        validate_unique_output_paths(
            [*(item.path for item in self.filtered), self.review, self.unactionable]
        )
        return self


def aggregate_output_spec_from_config(
    *, output_config: dict[str, Any]
) -> AggregateOutputSpec:
    return AggregateOutputSpec.model_validate(output_config)


@with_config(ConfigDict(extra="forbid"))
class PreparationTerminalRow(TypedDict):
    """Raw preparation terminal row, including prepare-owned provenance."""

    host: str
    registrable_domain: str
    route: str
    route_code: str
    route_reason: str
    delegation_status: str
    delegation_reason: str
    delegation_nameservers: list[str]
    host_resolution_status: str
    host_resolution_reason: str
    canonical_name: str
    resolved_ips: list[str]
    ip_location_status: str
    ip_location_reason: str
    ip_location_policy_status: str
    ip_location_policy_reason: str
    ip_location_provider: str
    ip_location_countries: list[str]
    ip_location_region_codes: list[str]
    ip_location_region_names: list[str]
    source_id: str
    source_input_label: str


_PREPARATION_TERMINAL_ROW = TypeAdapter(PreparationTerminalRow)


class PrepareAggregateManifest(PrepareAggregateModel):
    """Persisted prepare-to-aggregate JSON data handoff."""

    config_name: str
    public_suffix_snapshot: PublicSuffixSnapshot
    aggregate_output_spec: AggregateOutputSpec
    worker_ids: list[StrictStr]
    excluded_source_hosts: list[str]
    manually_added_domains: list[ManuallyAddedDomain]
    preparation_terminal_rows: list[dict[str, Any]]
    source_metadata: list[dict[str, Any]]
    source_records: list[dict[str, Any]]
    source_diagnostics: list[dict[str, Any]]

    @field_validator("worker_ids")
    @classmethod
    def _validate_worker_ids(cls, values: list[str]) -> list[str]:
        if any(not value or value != value.strip() for value in values) or len(
            values
        ) != len(set(values)):
            raise ValueError("invalid or duplicate aggregate worker id")
        return values

    def replay_sources(self) -> SourceItemHandoff:
        """Reparse the validated records and check standalone additions."""
        with use_public_suffix_snapshot(self.public_suffix_snapshot):
            result = SourceItemHandoff.from_records(
                sources=self.source_metadata,
                records=self.source_records,
                diagnostics=self.source_diagnostics,
            ).replay(set(self.excluded_source_hosts))
            validate_standalone_manual_additions(
                result, self.manually_added_domains, self.excluded_source_hosts
            )
            return result

    @field_validator("excluded_source_hosts")
    @classmethod
    def _validate_excluded_source_hosts(cls, values: list[str]) -> list[str]:
        if any(not value or value != value.strip() for value in values):
            raise ValueError("excluded source hosts must be non-empty trimmed values")
        if len(values) != len(set(values)):
            raise ValueError("excluded source hosts must not contain duplicates")
        return values

    @field_validator("preparation_terminal_rows", mode="after")
    @classmethod
    def _validate_preparation_terminal_rows(
        cls, values: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        return [
            _PREPARATION_TERMINAL_ROW.dump_python(
                _PREPARATION_TERMINAL_ROW.validate_python(value), mode="json"
            )
            for value in values
        ]


def write_prepare_aggregate_handoff(
    manifest: PrepareAggregateManifest, path: Path
) -> Path:
    """Publish a validated Prepare handoff to the supplied file."""
    payload = manifest.model_dump(mode="json", exclude={"aggregate_output_spec"})
    payload["output"] = manifest.aggregate_output_spec.model_dump(mode="json")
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
        load_prepare_aggregate_manifest(temporary)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)
    return path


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


def load_prepare_aggregate_manifest(path: Path) -> PrepareAggregateManifest:
    """Read and validate the contents of the Prepare handoff."""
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
    if not isinstance(payload, dict):
        raise ValueError("prepare aggregate manifest must be a JSON object")
    namespace = payload.get("config_name")
    if not isinstance(namespace, str) or not CONFIG_NAMESPACE_PATTERN.fullmatch(
        namespace
    ):
        raise ValueError("prepare aggregate config_name is required")
    output = payload.pop("output", None)
    if not isinstance(output, dict) or set(output) != {
        "filtered",
        "unactionable",
        "review",
    }:
        raise ValueError("invalid aggregate output configuration")
    if "aggregate_output_spec" in payload:
        raise ValueError(
            "unexpected aggregate_output_spec in prepare aggregate manifest"
        )
    try:
        result = PrepareAggregateManifest.model_validate(
            {
                **payload,
                "aggregate_output_spec": aggregate_output_spec_from_config(
                    output_config=output,
                ),
            }
        )
    except ValidationError as exc:
        raise ValueError(f"invalid prepare aggregate handoff {path}: {exc}") from exc
    validate_source_records(
        result.source_metadata,
        result.source_records,
        result.source_diagnostics,
    )
    return result


def validate_standalone_manual_additions(
    source_items: SourceItemHandoff,
    manually_added_domains: Iterable[ManuallyAddedDomain],
    excluded_source_hosts: Iterable[str],
) -> None:
    """Verify that standalone hosts are valid and disjoint from source targets."""
    source_hosts = source_items.valid_source_hosts
    excluded_hosts = set(excluded_source_hosts)
    seen_manual_hosts: set[str] = set()
    parser = DomainListParser()
    for item in manually_added_domains:
        if item.host in seen_manual_hosts or item.host in excluded_hosts:
            raise ValueError(
                f"duplicate or excluded standalone manual addition: {item.host!r}"
            )
        if item.host in source_hosts:
            raise ValueError(
                f"standalone manual addition already occurs in source: {item.host!r}"
            )
        if not parser.matches_plain_target(item.host, item.registrable_domain):
            raise ValueError(f"invalid standalone manual addition: {item.host!r}")
        seen_manual_hosts.add(item.host)
