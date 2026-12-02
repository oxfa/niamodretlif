"""Assignment wire contract shared by the Prepare writer and Worker reader."""

from __future__ import annotations

import json
import math
import os
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Annotated, Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    PrivateAttr,
    StrictBool,
    ValidationError,
    model_validator,
)

from workflow_pipeline.worker.domain_names import DomainSyntax
from workflow_pipeline.worker.handoff_identity import (
    CONFIG_NAMESPACE_PATTERN,
    require_numbered_worker_id,
)
from workflow_pipeline.worker.config import (
    DelegationTTLConfig,
    DNSECSConfig,
    DNSQueryRateLimitConfig,
    DNSResolverConfig,
    HostResolutionTTLConfig,
)
from workflow_pipeline.worker.host_resolution.lookup import (
    validate_host_resolution_cache_ttls,
)
from workflow_pipeline.worker.public_suffix import (
    PublicSuffixSnapshot,
    use_public_suffix_snapshot,
)
from workflow_pipeline.worker.runtime.stage_concurrency import (
    NONPOSITIVE_STAGE_COUNT_ERROR,
    RuntimeStageConcurrencyAdaptiveConfig,
    RuntimeStageConcurrencyMinimums,
)


class PrepareWorkerModel(BaseModel):
    """Base prepare-to-worker manifest model that rejects unknown fields."""

    model_config = ConfigDict(extra="forbid", frozen=True)


class WorkerRuntimeRootDNSQueryProfile(PrepareWorkerModel):
    """Effective shared DNS settings used by one root delegation profile."""

    default_resolvers: list[DNSResolverConfig]
    timeout: float
    retry_backoff_base_seconds: float
    query_rate_limit: DNSQueryRateLimitConfig


class WorkerRuntimeDelegationDNSProfile(PrepareWorkerModel):
    """Effective delegation-stage overrides for one root profile."""

    resolvers: list[DNSResolverConfig] | None
    timeout: float | None
    query_rate_limit: DNSQueryRateLimitConfig | None
    retry_attempts: int
    cache_ttl_days: DelegationTTLConfig


class PreparedDelegationProfile(PrepareWorkerModel):
    """Source-blind effective DNS settings for one registrable-root query."""

    dns_query: WorkerRuntimeRootDNSQueryProfile
    delegation: WorkerRuntimeDelegationDNSProfile


class PreparedManualRoutingProfile(PrepareWorkerModel):
    """Source-blind manual routing flags for one input domain."""

    manually_selected_for_filtered: StrictBool
    manually_added: StrictBool

    @model_validator(mode="after")
    def _validate_mutually_exclusive_flags(self) -> "PreparedManualRoutingProfile":
        if self.manually_selected_for_filtered and self.manually_added:
            raise ValueError("input domain cannot be manually selected and added")
        return self


class WorkerRuntimeHostResolutionProfile(PrepareWorkerModel):
    """Fully effective host-resolution settings for one input domain."""

    resolvers: list[DNSResolverConfig]
    timeout: float
    retry_backoff_base_seconds: float
    query_rate_limit: DNSQueryRateLimitConfig
    retry_attempts: int
    ecs: DNSECSConfig
    resolve_www_for_registrable_domain: bool
    cache_ttl_days: HostResolutionTTLConfig


class WorkerRuntimeIpLocationMatchList(PrepareWorkerModel):
    """IP-location include/exclude country and region values."""

    countries: list[str]
    regions: list[str]


class WorkerRuntimeLocationPolicyProfile(PrepareWorkerModel):
    """Effective IP-location policy with no credential input."""

    enabled: bool
    match_scope: Literal["all_ips", "any_ip"]
    include: WorkerRuntimeIpLocationMatchList
    exclude: WorkerRuntimeIpLocationMatchList


class WorkerRuntimeIpLocationProfile(PrepareWorkerModel):
    """Effective credential-free IP-location settings for one input domain."""

    timeout: float
    cache_ttl_days: int
    policy: WorkerRuntimeLocationPolicyProfile
    requires_region_lookup: bool
    effective_provider: Literal["ipinfo_lite", "geojs"]


class PreparedRuntimeProfiles(PrepareWorkerModel):
    """Worker-local tables of distinct effective stage settings."""

    delegation: list[PreparedDelegationProfile]
    host_resolution: list[WorkerRuntimeHostResolutionProfile]
    ip_location: list[WorkerRuntimeIpLocationProfile]


def profile_value_key(profile: PrepareWorkerModel) -> str:
    """Compare complete normalized profile values without reordering arrays."""
    return json.dumps(
        profile.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )


ProfileId = Annotated[int, Field(strict=True, ge=0)]


class PreparedInputDomainWork(PrepareWorkerModel):
    """One unique source-blind input domain and the routes it can execute."""

    manual_routing: PreparedManualRoutingProfile
    host_resolution_profile_id: ProfileId | None = None
    ip_location_profile_id: ProfileId | None = None

    @model_validator(mode="after")
    def _validate_stage_profiles(self) -> "PreparedInputDomainWork":
        if (
            "host_resolution_profile_id" in self.model_fields_set
            and self.host_resolution_profile_id is None
        ):
            raise ValueError("host_resolution_profile_id must be omitted when disabled")
        if (
            "ip_location_profile_id" in self.model_fields_set
            and self.ip_location_profile_id is None
        ):
            raise ValueError("ip_location_profile_id must be omitted when disabled")
        if (
            self.ip_location_profile_id is not None
            and self.host_resolution_profile_id is None
        ):
            raise ValueError("ip_location_profile_id requires host resolution")
        if (
            self.manual_routing.manually_selected_for_filtered
            or self.manual_routing.manually_added
        ) and (
            self.host_resolution_profile_id is not None
            or self.ip_location_profile_id is not None
        ):
            raise ValueError("manual input domains cannot carry host/IP profiles")
        return self


class PreparedDelegationRootWork(PrepareWorkerModel):
    """One atomic root assignment with its unique input-domain work."""

    delegation_profile_id: ProfileId
    input_domains: dict[str, PreparedInputDomainWork]

    @model_validator(mode="after")
    def _validate_input_domains(self) -> "PreparedDelegationRootWork":
        if not self.input_domains:
            raise ValueError("delegation root must assign at least one input domain")
        return self


class PreparedRuntimeMetadata(PrepareWorkerModel):
    """Canonical source-blind root-to-input-domain worker work manifest."""

    profiles: PreparedRuntimeProfiles
    delegation_roots: dict[str, PreparedDelegationRootWork]
    _validated_domains_by_root: dict[str, frozenset[str]] | None = PrivateAttr(
        default=None
    )

    @model_validator(mode="after")
    def _validate_assignment(self) -> "PreparedRuntimeMetadata":
        syntax = DomainSyntax()
        tables = {
            "delegation": self.profiles.delegation,
            "host_resolution": self.profiles.host_resolution,
            "ip_location": self.profiles.ip_location,
        }
        used: dict[str, set[int]] = {stage: set() for stage in tables}

        def record_profile(stage: str, index: int, owner: str) -> None:
            if index >= len(tables[stage]):
                raise ValueError(
                    f"{owner!r}: {stage}_profile_id {index} is out of range"
                )
            used[stage].add(index)

        for root_key, root_work in self.delegation_roots.items():
            if not syntax.matches_identity(root_key, root_key):
                raise ValueError(
                    f"delegation_roots key is not a registrable domain: {root_key!r}"
                )
            record_profile("delegation", root_work.delegation_profile_id, root_key)
            for input_domain, work in root_work.input_domains.items():
                if not syntax.matches_identity(input_domain, root_key):
                    raise ValueError(
                        "input domain does not match its registrable root: "
                        f"{input_domain!r} under {root_key!r}"
                    )
                if work.host_resolution_profile_id is not None:
                    record_profile(
                        "host_resolution", work.host_resolution_profile_id, input_domain
                    )
                if work.ip_location_profile_id is not None:
                    record_profile(
                        "ip_location", work.ip_location_profile_id, input_domain
                    )
        for stage, table in tables.items():
            if len({profile_value_key(profile) for profile in table}) != len(table):
                raise ValueError(f"duplicate profile in {stage} table")
            if len(used[stage]) != len(table):
                unused = sorted(set(range(len(table))) - used[stage])
                raise ValueError(f"unused profile IDs in {stage} table: {unused}")
        self._validate_host_cache_ttls()
        self._validated_domains_by_root = self._input_domains_by_root()
        return self

    def validated_input_domains_by_root(self) -> dict[str, frozenset[str]]:
        """Return the root and host keys checked by Prepare assignment validation."""
        if self._validated_domains_by_root is not None:
            domains_by_root = self._input_domains_by_root()
            if domains_by_root == self._validated_domains_by_root:
                return domains_by_root
        raise TypeError("coverage requires a validated Prepare assignment")

    def _input_domains_by_root(self) -> dict[str, frozenset[str]]:
        return {
            root: frozenset(work.input_domains)
            for root, work in self.delegation_roots.items()
        }

    def _validate_host_cache_ttls(self) -> None:
        """Verify overlapping queried names after profile references are validated."""
        profiles = [
            profile.model_dump(mode="json") for profile in self.profiles.host_resolution
        ]
        for root, work in self.delegation_roots.items():
            validate_host_resolution_cache_ttls(
                root,
                {
                    host: profiles[domain.host_resolution_profile_id]
                    for host, domain in work.input_domains.items()
                    if domain.host_resolution_profile_id is not None
                },
            )

    def to_manifest_payload(self) -> dict[str, Any]:
        """Serialize the assignment, omitting only disabled stage references."""
        payload = self.model_dump(mode="json")
        for root in payload["delegation_roots"].values():
            for domain in root["input_domains"].values():
                if domain["host_resolution_profile_id"] is None:
                    domain.pop("host_resolution_profile_id")
                if domain["ip_location_profile_id"] is None:
                    domain.pop("ip_location_profile_id")
        return payload


class WorkerRuntimeStageConcurrencyMinimumsSpec(RuntimeStageConcurrencyMinimums):
    """Worker-local async stage concurrency minimums in worker manifests."""

    model_config = ConfigDict(frozen=True)


class WorkerRuntimeStageConcurrencyAdaptiveSpec(RuntimeStageConcurrencyAdaptiveConfig):
    """Adaptive worker-local stage concurrency settings in worker manifests."""

    model_config = ConfigDict(extra="forbid", frozen=True)


class WorkerRuntimeStageConcurrencySpec(PrepareWorkerModel):
    """Worker-local stage concurrency settings in worker manifests."""

    minimums: WorkerRuntimeStageConcurrencyMinimumsSpec
    adaptive: WorkerRuntimeStageConcurrencyAdaptiveSpec = Field(
        default_factory=WorkerRuntimeStageConcurrencyAdaptiveSpec
    )


class WorkerRuntimeSettingsSpec(PrepareWorkerModel):
    """Canonical runtime settings persisted in worker manifests."""

    stage_concurrency: WorkerRuntimeStageConcurrencySpec


class WorkerRuntimeSpec(PrepareWorkerModel):
    """Prepare-owned runtime config for one worker execution."""

    config_name: str
    runtime: WorkerRuntimeSettingsSpec


class PrepareWorkerManifest(PrepareWorkerModel):
    """Persisted prepare-to-worker runtime manifest."""

    worker_id: str
    public_suffix_snapshot: PublicSuffixSnapshot
    runtime_spec: WorkerRuntimeSpec
    prepared_metadata: PreparedRuntimeMetadata


class InvalidWorkerConcurrency(ValueError):
    """Reject a stage minimum while retaining the Worker identity and PSL digest."""

    def __init__(self, worker_id: str, message: str, *, public_suffix_snapshot_sha256: str) -> None:
        super().__init__(message)
        self.worker_id = worker_id
        self.public_suffix_snapshot_sha256 = public_suffix_snapshot_sha256


def prepare_worker_handoff_name(worker_id: str) -> str:
    require_numbered_worker_id(worker_id)
    return f"prepare-to-{worker_id}.json"


def write_prepare_worker_handoff(
    manifest: PrepareWorkerManifest, config_path: Path,
) -> Path:
    """Publish a source-blind assignment to the supplied file."""
    payload = {
        "worker_id": manifest.worker_id,
        "config_name": manifest.runtime_spec.config_name,
        "public_suffix_snapshot": manifest.public_suffix_snapshot.model_dump(mode="json"),
        "runtime_spec": {
            "runtime": manifest.runtime_spec.runtime.model_dump(mode="json")
        },
        "prepared_metadata": manifest.prepared_metadata.to_manifest_payload(),
    }
    config_path.parent.mkdir(parents=True, exist_ok=True)
    handle = NamedTemporaryFile(
        mode="w", encoding="utf-8", newline="\n", dir=config_path.parent, delete=False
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
        os.replace(temporary, config_path)
    finally:
        temporary.unlink(missing_ok=True)
    return config_path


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


def load_prepare_worker_assignment(config_path: Path) -> PrepareWorkerManifest:
    """Load the assignment using the snapshot carried in its handoff."""
    if not config_path.is_file():
        raise FileNotFoundError(
            f"prepare worker configuration is missing: {config_path}"
        )
    try:
        with config_path.open(encoding="utf-8") as handle:
            payload = json.load(
                handle,
                object_pairs_hook=_unique_json_object,
                parse_float=_finite_json_float,
                parse_constant=_reject_json_constant,
            )
    except (OSError, RecursionError, ValueError) as exc:
        raise ValueError(f"unable to read JSON handoff {config_path}: {exc}") from exc
    if not isinstance(payload, dict) or set(payload) - {"public_suffix_snapshot"} != {
        "worker_id",
        "config_name",
        "runtime_spec",
        "prepared_metadata",
    }:
        raise ValueError(f"invalid prepare worker configuration {config_path}")
    worker_id = payload["worker_id"]
    if not isinstance(worker_id, str):
        raise ValueError("prepare worker worker_id must be a string")
    require_numbered_worker_id(worker_id)
    config_name = payload["config_name"]
    if not isinstance(config_name, str) or not CONFIG_NAMESPACE_PATTERN.fullmatch(
        config_name
    ):
        raise ValueError("prepare worker config_name is required")
    runtime = payload["runtime_spec"]
    if not isinstance(runtime, dict) or set(runtime) != {"runtime"}:
        raise ValueError("invalid prepare worker runtime fields")
    if "public_suffix_snapshot" not in payload:
        raise ValueError("prepare worker public_suffix_snapshot is required")
    try:
        snapshot = PublicSuffixSnapshot.model_validate(payload["public_suffix_snapshot"])
    except ValidationError as exc:
        raise ValueError(f"invalid prepare worker public_suffix_snapshot: {exc}") from exc
    try:
        with use_public_suffix_snapshot(snapshot):
            manifest = PrepareWorkerManifest.model_validate(
                {
                    "worker_id": worker_id,
                    "public_suffix_snapshot": snapshot,
                    "runtime_spec": {**runtime, "config_name": config_name},
                    "prepared_metadata": payload["prepared_metadata"],
                }
            )
    except ValidationError as exc:
        errors = exc.errors()
        details = "; ".join(
            f"{'.'.join(str(part) for part in error.get('loc', ())) or 'manifest'}: "
            f"{error.get('msg', 'validation failed')}"
            for error in errors
        )
        message = f"invalid prepare worker configuration {config_path}: {details}"
        if all(error["type"] == NONPOSITIVE_STAGE_COUNT_ERROR for error in errors):
            raise InvalidWorkerConcurrency(
                worker_id, message, public_suffix_snapshot_sha256=snapshot.sha256,
            ) from exc
        raise ValueError(message) from exc
    _require_effective_fields(manifest.runtime_spec, "runtime_spec")
    _require_effective_fields(
        manifest.prepared_metadata.profiles, "prepared_metadata.profiles"
    )
    return manifest


def _require_effective_fields(value: object, path: str) -> None:
    """Reject omitted effective fields even when the model provides defaults."""
    if isinstance(value, BaseModel):
        for name in type(value).model_fields:
            field_path = f"{path}.{name}"
            if name not in value.model_fields_set:
                raise ValueError(f"{field_path}: field is required")
            _require_effective_fields(getattr(value, name), field_path)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _require_effective_fields(item, f"{path}.{index}")
