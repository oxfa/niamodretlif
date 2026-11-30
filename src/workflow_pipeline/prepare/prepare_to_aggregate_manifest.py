"""Prepare-owned manifests consumed by aggregate jobs."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    TypeAdapter,
    ValidationError,
    field_validator,
    model_validator,
    with_config,
)

from workflow_pipeline.config_namespace import CONFIG_NAMESPACE_PATTERN
from workflow_pipeline.handoff_io import read_csv, read_yaml, write_csv, write_yaml
from workflow_pipeline.paths.layout import PathLayout
from workflow_pipeline.pipeline_run.config_schema import validate_unique_output_paths
from workflow_pipeline.worker.output.rows import IPLocationOutputFields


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
    """Repo-relative aggregate output/cache/log paths."""

    filtered: list[FilteredOutputSpec] = Field(min_length=1)
    unactionable: str
    review: str
    audit: str
    log: str
    cache: str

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

    def resolve_paths(self, state_root: Path) -> dict[str, Path]:
        """Return resolved aggregate paths rooted at one pipeline-run workspace root."""
        publish_root = PathLayout(state_root).output.publish_worktree_root()
        return {
            "unactionable": publish_root / Path(self.unactionable),
            "review": publish_root / Path(self.review),
            "audit": state_root / Path(self.audit),
            "log": state_root / Path(self.log),
            "cache": state_root / Path(self.cache),
        }

    def resolve_filtered(self, state_root: Path) -> list[tuple[Path, str]]:
        """Resolve configured filtered outputs in the publish worktree."""
        publish_root = PathLayout(state_root).output.publish_worktree_root()
        return [(publish_root / Path(item.path), item.format) for item in self.filtered]


def aggregate_output_spec_from_config(
    *, config_name: str, output_config: dict[str, Any]
) -> AggregateOutputSpec:
    """Project configured outputs and run paths into the aggregate handoff."""
    paths = PathLayout(Path(".")).aggregate_paths(config_name=config_name)
    return AggregateOutputSpec.model_validate(
        {
            "filtered": output_config["filtered"],
            "unactionable": output_config["unactionable"],
            "review": output_config["review"],
            "audit": paths.raw_audit.as_posix(),
            "log": paths.runtime_log.as_posix(),
            "cache": paths.cache.as_posix(),
        }
    )


@with_config(ConfigDict(extra="forbid"))
class PreparationTerminalRow(IPLocationOutputFields):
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
    ip_location_countries: list[str]
    ip_location_region_codes: list[str]
    ip_location_region_names: list[str]
    source_id: str
    source_input_label: str


_PREPARATION_TERMINAL_ROW = TypeAdapter(PreparationTerminalRow)


class PrepareAggregateManifest(PrepareAggregateModel):
    """Persisted prepare-to-aggregate JSON data handoff."""

    batch_id: str
    config_name: str
    aggregate_output_spec: AggregateOutputSpec
    worker_ids: list[str]
    excluded_source_hosts: list[str]
    manually_added_domains: list[ManuallyAddedDomain]
    preparation_terminal_rows: list[dict[str, Any]]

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

    def resolve_paths(self, state_root: Path) -> dict[str, Path]:
        """Return resolved aggregate-managed paths for this batch."""
        return self.aggregate_output_spec.resolve_paths(state_root)


def write_prepare_aggregate_handoff(
    manifest: PrepareAggregateManifest, *, state_root: Path
) -> list[Path]:
    """Write aggregate configuration and its separate input tables."""
    paths = PathLayout(state_root).workflow_state
    batch_id = manifest.batch_id
    config = paths.prepare_aggregate_config_path(batch_id=batch_id)
    workers = paths.batch_worker_ids_path(batch_id=batch_id)
    manual = paths.batch_manual_domains_path(batch_id=batch_id)
    terminal = paths.batch_preparation_terminal_path(batch_id=batch_id)
    output = manifest.aggregate_output_spec.model_dump(mode="json")
    for key in ("audit", "log", "cache"):
        output.pop(key)
    write_yaml(
        config,
        {
            "batch_id": batch_id,
            "config_name": manifest.config_name,
            "excluded_source_hosts": manifest.excluded_source_hosts,
            "output": output,
        },
    )
    write_csv(
        workers, ("worker_id",), [{"worker_id": value} for value in manifest.worker_ids]
    )
    write_csv(
        manual,
        ("host", "registrable_domain_present", "registrable_domain"),
        [
            {
                "host": item.host,
                "registrable_domain_present": "1"
                if item.registrable_domain is not None
                else "0",
                "registrable_domain": item.registrable_domain or "",
            }
            for item in manifest.manually_added_domains
        ],
    )
    write_yaml(terminal, manifest.preparation_terminal_rows)
    return [config, workers, manual, terminal]


def load_prepare_aggregate_manifest_for_batch(
    *, batch_id: str, state_root: Path
) -> PrepareAggregateManifest:
    """Load and validate the separate prepare-to-aggregate handoff files."""
    paths = PathLayout(state_root).workflow_state
    config_path = paths.prepare_aggregate_config_path(batch_id=batch_id)
    payload = read_yaml(config_path)
    if not isinstance(payload, dict) or set(payload) != {
        "batch_id",
        "config_name",
        "excluded_source_hosts",
        "output",
    }:
        raise ValueError(f"invalid prepare aggregate configuration {config_path}")
    if payload["batch_id"] != batch_id:
        raise ValueError("prepare aggregate configuration batch_id mismatch")
    config_name = payload["config_name"]
    if not isinstance(config_name, str) or not CONFIG_NAMESPACE_PATTERN.fullmatch(
        config_name
    ):
        raise ValueError("prepare aggregate config_name is required")
    output = payload["output"]
    if not isinstance(output, dict) or set(output) != {
        "filtered",
        "unactionable",
        "review",
    }:
        raise ValueError("invalid aggregate output configuration")
    derived = PathLayout(Path(".")).aggregate_paths(config_name=config_name)
    output.update(
        {
            "audit": derived.raw_audit.as_posix(),
            "log": derived.runtime_log.as_posix(),
            "cache": derived.cache.as_posix(),
        }
    )
    workers = [
        row["worker_id"]
        for row in read_csv(
            paths.batch_worker_ids_path(batch_id=batch_id), ("worker_id",)
        )
    ]
    if any(not worker for worker in workers) or len(workers) != len(set(workers)):
        raise ValueError("invalid or duplicate aggregate worker id")
    manual = _load_manual_domains(paths.batch_manual_domains_path(batch_id=batch_id))
    terminal = read_yaml(paths.batch_preparation_terminal_path(batch_id=batch_id))
    if not isinstance(terminal, list):
        raise ValueError("preparation terminal rows must be a YAML sequence")
    try:
        return PrepareAggregateManifest.model_validate(
            {
                "batch_id": batch_id,
                "config_name": config_name,
                "aggregate_output_spec": output,
                "worker_ids": workers,
                "excluded_source_hosts": payload["excluded_source_hosts"],
                "manually_added_domains": manual,
                "preparation_terminal_rows": terminal,
            }
        )
    except ValidationError as exc:
        raise ValueError(
            f"invalid prepare aggregate handoff {config_path}: {exc}"
        ) from exc


def _load_manual_domains(path: Path) -> list[dict[str, str | None]]:
    """Read manual domains while retaining nullable domain values."""
    manual = []
    for row in read_csv(
        path,
        ("host", "registrable_domain_present", "registrable_domain"),
    ):
        present = row["registrable_domain_present"]
        if present not in {"0", "1"} or (present == "0" and row["registrable_domain"]):
            raise ValueError("invalid manual domain presence flag")
        manual.append(
            {
                "host": row["host"],
                "registrable_domain": row["registrable_domain"]
                if present == "1"
                else None,
            }
        )
    return manual
