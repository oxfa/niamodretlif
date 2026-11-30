"""Configuration loading and normalization for the DNS actionability pipeline."""

from __future__ import annotations

import ipaddress
import math
import re
from pathlib import Path
from typing import Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)

from workflow_pipeline.prepare.stage_concurrency import (
    RuntimeStageConcurrencyAdaptiveConfig,
)
from workflow_pipeline.worker.dns_query.policy import DNSConfigPolicy
from workflow_pipeline.worker.runtime.constants import (
    DELEGATION_STAGE_CONCURRENCY,
    DNS_HOST_RESOLUTION_STAGE_CONCURRENCY,
    IP_LOCATION_STAGE_CONCURRENCY,
)


def _is_safe_relative_path(value: str, *, validate_characters: bool) -> bool:
    """Return whether a config path stays relative and inside the repository."""
    path_value = value.strip()
    if not path_value or path_value == "." or path_value.endswith("/") or "\\" in path_value:
        return False
    if validate_characters and not re.fullmatch(r"[A-Za-z0-9._/-]+", path_value):
        return False
    path = Path(path_value)
    return not path.is_absolute() and ".." not in path.parts


class StrictModel(BaseModel):
    """Base model that rejects unknown fields."""

    model_config = ConfigDict(extra="forbid")


class IpLocationMatchList(StrictModel):
    """Normalized include/exclude country and region lists."""

    countries: list[str] = Field(default_factory=list)
    regions: list[str] = Field(default_factory=list)

    @field_validator("countries", mode="after")
    @classmethod
    def _normalize_countries(cls, values: list[str]) -> list[str]:
        return [value.strip().upper() for value in values]

    @field_validator("regions", mode="after")
    @classmethod
    def _normalize_regions(cls, values: list[str]) -> list[str]:
        normalized: list[str] = []
        for value in values:
            stripped = value.strip()
            if not stripped:
                raise ValueError(
                    "ip_location policy region entries must be non-empty strings"
                )
            normalized.append(stripped)
        return normalized


class LocationPolicyConfig(StrictModel):
    """IP-location policy settings."""

    enabled: bool = False
    match_scope: Literal["all_ips", "any_ip"] = "all_ips"
    include: IpLocationMatchList = Field(default_factory=IpLocationMatchList)
    exclude: IpLocationMatchList = Field(default_factory=IpLocationMatchList)


class IPLocationConfig(StrictModel):
    """Source or default IP-location configuration."""

    enabled: bool = False
    timeout: float = 5.0
    cache_ttl_days: int = 7
    policy: LocationPolicyConfig = Field(default_factory=LocationPolicyConfig)

    @model_validator(mode="before")
    @classmethod
    def _reject_configured_token(cls, value: Any) -> Any:
        if isinstance(value, dict) and "token" in value:
            raise ValueError(
                "ip_location.token is not accepted; provide credentials through "
                "IP_LOCATION_IPINFO_TOKEN"
            )
        return value

    @field_validator("cache_ttl_days", mode="after")
    @classmethod
    def _validate_cache_ttl_days(cls, value: int) -> int:
        if value < 0:
            raise ValueError("ip_location.cache_ttl_days must be >= 0")
        return value


class FetchConfig(StrictModel):
    """Fetch timeout settings."""

    request_timeout: float = 30.0


class DNSProviderRateLimitConfig(StrictModel):
    """DNS query limit for one resolver provider."""

    qps_per_worker: float
    burst: int
    max_pending: int

    @field_validator("qps_per_worker", mode="after")
    @classmethod
    def _validate_qps(cls, value: float) -> float:
        if not math.isfinite(value) or value <= 0:
            raise ValueError("dns provider qps_per_worker must be finite and positive")
        return float(value)

    @field_validator("burst", "max_pending", mode="after")
    @classmethod
    def _validate_positive_int(cls, value: int) -> int:
        if value < 1:
            raise ValueError("dns provider burst and max_pending must be >= 1")
        return value


class DNSRateLimitProvidersConfig(StrictModel):
    """Provider-specific project safety defaults for DNS rate limiting."""

    # These worker-local caps are project safety defaults, not provider-published
    # guarantees.
    system_resolver: DNSProviderRateLimitConfig = Field(
        default_factory=lambda: DNSProviderRateLimitConfig(
            qps_per_worker=60.0,
            burst=10,
            max_pending=32,
        )
    )
    google_public_dns: DNSProviderRateLimitConfig = Field(
        default_factory=lambda: DNSProviderRateLimitConfig(
            qps_per_worker=30.0,
            burst=5,
            max_pending=16,
        )
    )
    quad9_ecs_public_dns: DNSProviderRateLimitConfig = Field(
        default_factory=lambda: DNSProviderRateLimitConfig(
            qps_per_worker=30.0,
            burst=5,
            max_pending=16,
        )
    )
    cloudflare_public_dns: DNSProviderRateLimitConfig = Field(
        default_factory=lambda: DNSProviderRateLimitConfig(
            qps_per_worker=12.0,
            burst=2,
            max_pending=8,
        )
    )
    opendns_public_dns: DNSProviderRateLimitConfig = Field(
        default_factory=lambda: DNSProviderRateLimitConfig(
            qps_per_worker=12.0,
            burst=2,
            max_pending=8,
        )
    )
    controld_unfiltered_public_dns: DNSProviderRateLimitConfig = Field(
        default_factory=lambda: DNSProviderRateLimitConfig(
            qps_per_worker=12.0,
            burst=2,
            max_pending=8,
        )
    )
    dns_sb_public_dns: DNSProviderRateLimitConfig = Field(
        default_factory=lambda: DNSProviderRateLimitConfig(
            qps_per_worker=12.0,
            burst=2,
            max_pending=8,
        )
    )
    unrecognized_resolver: DNSProviderRateLimitConfig = Field(
        default_factory=lambda: DNSProviderRateLimitConfig(
            qps_per_worker=12.0,
            burst=2,
            max_pending=8,
        )
    )


class DNSQueryRateLimitConfig(StrictModel):
    """DNS query rate limiting settings."""

    enabled: bool = True
    providers: DNSRateLimitProvidersConfig = Field(
        default_factory=DNSRateLimitProvidersConfig
    )


class DNSResolverConfig(StrictModel):
    """One recursive DNS resolver endpoint and optional traffic weight."""

    resolver: str
    weight: int | None = None

    @field_validator("resolver", mode="after")
    @classmethod
    def _normalize_resolver(cls, value: str) -> str:
        return DNSConfigPolicy().normalize_resolver_literal(
            value, field_name="dns resolver"
        )

    @field_validator("weight", mode="before")
    @classmethod
    def _validate_weight(cls, value: Any) -> int | None:
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError("dns resolver weight must be an integer >= 1")
        if value < 1:
            raise ValueError("dns resolver weight must be an integer >= 1")
        return value


class DNSECSConfig(StrictModel):
    """EDNS Client Subnet settings."""

    enabled: bool = False
    subnet: str = ""
    scope_prefix_length: int = 0

    @field_validator("subnet", mode="after")
    @classmethod
    def _normalize_subnet(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            return ""
        try:
            network = ipaddress.ip_network(stripped, strict=False)
        except ValueError as exc:
            raise ValueError(
                "host_resolution.ecs.subnet must be a valid CIDR subnet"
            ) from exc
        return network.with_prefixlen

    @model_validator(mode="after")
    def _validate_ecs(self) -> "DNSECSConfig":
        if not self.enabled:
            return self
        if not self.subnet:
            raise ValueError(
                "host_resolution.ecs.enabled=true requires "
                "host_resolution.ecs.subnet"
            )
        network = ipaddress.ip_network(self.subnet, strict=False)
        if not 0 <= self.scope_prefix_length <= network.max_prefixlen:
            raise ValueError(
                "host_resolution.ecs.scope_prefix_length must be within "
                "the subnet address family range"
            )
        return self


class DNSStageResolverConfig(StrictModel):
    """Optional resolver overrides for one DNS stage."""

    resolvers: list[DNSResolverConfig] | None = None
    timeout: float | None = None
    query_rate_limit: DNSQueryRateLimitConfig | None = None

    @field_validator("timeout", mode="after")
    @classmethod
    def _validate_timeout(cls, value: float | None) -> float | None:
        if value is None:
            return None
        return DNSConfigPolicy().validate_timeout(value)

    @field_validator("resolvers", mode="after")
    @classmethod
    def _validate_resolver_weights(
        cls, values: list[DNSResolverConfig] | None
    ) -> list[DNSResolverConfig] | None:
        if values is None:
            return None
        return DNSConfigPolicy().validate_resolver_weights(
            values, field_name="dns stage resolvers"
        )


class DelegationTTLConfig(StrictModel):
    """Delegation cache TTLs."""

    actionable: int = 7
    unactionable: int = 1

    @field_validator("actionable", "unactionable", mode="after")
    @classmethod
    def _validate_ttl_days(cls, value: int) -> int:
        if value < 0:
            raise ValueError("delegation cache TTL values must be >= 0")
        return value


class HostResolutionTTLConfig(StrictModel):
    """Cache TTLs for stable exact-host resolution outcomes."""

    resolved: int = 1
    nodata: int = 1
    nxdomain: int = 1

    @field_validator("resolved", "nodata", "nxdomain", mode="after")
    @classmethod
    def _validate_ttl_days(cls, value: int) -> int:
        if value < 0:
            raise ValueError("host-resolution cache TTL values must be >= 0")
        return value


class DelegationConfig(DNSStageResolverConfig):
    """Mandatory delegation resolver settings."""

    retry_attempts: int = 3
    cache_ttl_days: DelegationTTLConfig = Field(default_factory=DelegationTTLConfig)

    @model_validator(mode="before")
    @classmethod
    def _reject_host_resolution_only_fields(cls, value: Any) -> Any:
        if isinstance(value, dict) and "ecs" in value:
            raise ValueError(
                "delegation.ecs is unsupported; ECS only applies to "
                "host_resolution.ecs"
            )
        return value

    @field_validator("retry_attempts", mode="after")
    @classmethod
    def _validate_retry_attempts(cls, value: int) -> int:
        if value < 1:
            raise ValueError("delegation.retry_attempts must be >= 1")
        return value


class HostResolutionConfig(DNSStageResolverConfig):
    """Optional host-resolution stage settings."""

    enabled: bool | None = None
    retry_attempts: int = 3
    ecs: DNSECSConfig = Field(default_factory=DNSECSConfig)
    resolve_www_for_registrable_domain: bool = True
    cache_ttl_days: HostResolutionTTLConfig = Field(default_factory=HostResolutionTTLConfig)

    @field_validator("cache_ttl_days", mode="before")
    @classmethod
    def _normalize_resolved_ttl(cls, value: Any) -> Any:
        """Apply the standard resolved TTL when it is explicitly null."""
        if isinstance(value, dict) and "resolved" in value and value["resolved"] is None:
            return {**value, "resolved": HostResolutionTTLConfig().resolved}
        return value

    @field_validator("retry_attempts", mode="after")
    @classmethod
    def _validate_retry_attempts(cls, value: int) -> int:
        if value < 1:
            raise ValueError("host_resolution.retry_attempts must be >= 1")
        return value


class DNSQueryConfig(StrictModel):
    """Shared DNS query resolver pool settings."""

    default_resolvers: list[DNSResolverConfig] = Field(default_factory=list)
    timeout: float = 5.0
    retry_backoff_base_seconds: float = 1.0
    query_rate_limit: DNSQueryRateLimitConfig = Field(
        default_factory=DNSQueryRateLimitConfig
    )

    @field_validator("default_resolvers", mode="after")
    @classmethod
    def _validate_default_resolver_weights(
        cls, values: list[DNSResolverConfig]
    ) -> list[DNSResolverConfig]:
        return DNSConfigPolicy().validate_resolver_weights(
            values, field_name="dns_query.default_resolvers"
        )

    @field_validator("timeout", mode="after")
    @classmethod
    def _validate_timeout(cls, value: float) -> float:
        return DNSConfigPolicy().validate_timeout(value)

    @field_validator("retry_backoff_base_seconds", mode="after")
    @classmethod
    def _validate_retry_backoff_base_seconds(cls, value: float) -> float:
        return DNSConfigPolicy().validate_retry_backoff_base_seconds(value)


class FilteredOutputConfig(StrictModel):
    """One filtered output path and its line format."""

    path: str
    format: Literal["plain", "hosts", "adblock"] = "plain"

    @field_validator("path", mode="after")
    @classmethod
    def _validate_path(cls, value: str) -> str:
        path = value.strip()
        if not _is_safe_relative_path(path, validate_characters=True):
            raise ValueError(
                "output.filtered[].path must be a safe relative path using "
                "letters, digits, dots, underscores, hyphens, and slashes"
            )
        return Path(path).as_posix()


def validate_unique_output_paths(paths: list[str]) -> None:
    """Require a separate destination for each published output."""
    if len(set(paths)) != len(paths):
        raise ValueError("output paths must be unique")


class OutputConfig(StrictModel):
    """Config-wide publish output settings."""

    filtered: list[FilteredOutputConfig] = Field(min_length=1)
    review: str
    unactionable: str

    @field_validator("review", "unactionable", mode="after")
    @classmethod
    def _validate_output_path(cls, value: str, info: Any) -> str:
        path = value.strip()
        if not _is_safe_relative_path(path, validate_characters=True):
            raise ValueError(
                f"output.{info.field_name} must be a safe relative path using "
                "letters, digits, dots, underscores, hyphens, and slashes"
            )
        return Path(path).as_posix()

    @model_validator(mode="after")
    def _validate_output_paths(self) -> "OutputConfig":
        validate_unique_output_paths(
            [*(item.path for item in self.filtered), self.review, self.unactionable]
        )
        return self


class ManualInputsConfig(StrictModel):
    """Config-scoped directories for each operator-managed input category."""

    manually_selected_for_filtered: str = "manual_inputs/manually_selected_for_filtered"
    manually_excluded_from_sources: str = "manual_inputs/manually_excluded_from_sources"
    manually_added: str = "manual_inputs/manually_added"

    @field_validator(
        "manually_selected_for_filtered",
        "manually_excluded_from_sources",
        "manually_added",
        mode="after",
    )
    @classmethod
    def _validate_directory(cls, value: str, info: Any) -> str:
        directory = value.strip()
        if not _is_safe_relative_path(directory, validate_characters=False):
            raise ValueError(
                f"manual_inputs.{info.field_name} must be a relative directory "
                "inside the repository"
            )
        return Path(directory).as_posix()

    @model_validator(mode="after")
    def _validate_distinct_directories(self) -> "ManualInputsConfig":
        directories = (
            self.manually_selected_for_filtered,
            self.manually_excluded_from_sources,
            self.manually_added,
        )
        if len(set(directories)) != len(directories):
            raise ValueError("manual_inputs category directories must be unique")
        return self


class InputConfig(StrictModel):
    """Input source settings."""

    type: Literal["file", "url"]
    location: str
    format: str = "auto"
    label: str = ""

    @field_validator("location", mode="after")
    @classmethod
    def _validate_location(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("input.location must be a non-empty string")
        return stripped

    @field_validator("format", mode="after")
    @classmethod
    def _normalize_format(cls, value: str) -> str:
        normalized = value.strip().lower()
        allowed_values = {"auto", "plain", "hosts", "adblock", "dnsmasq"}
        if normalized not in allowed_values:
            raise ValueError(
                "input.format must be one of auto, plain, hosts, adblock, dnsmasq"
            )
        return normalized

    @field_validator("label", mode="after")
    @classmethod
    def _normalize_label(cls, value: str) -> str:
        return value.strip()


class RuntimeStageConcurrencyMinimumsConfig(StrictModel):
    """Minimum worker-local async stage concurrency counts."""

    delegation: int = DELEGATION_STAGE_CONCURRENCY
    host_resolution: int = DNS_HOST_RESOLUTION_STAGE_CONCURRENCY
    ip_location: int = IP_LOCATION_STAGE_CONCURRENCY

    @field_validator("delegation", "host_resolution", "ip_location", mode="after")
    @classmethod
    def _validate_stage_concurrency(cls, value: int) -> int:
        if value < 1:
            raise ValueError("runtime stage concurrency counts must be >= 1")
        return value


class RuntimeStageConcurrencyConfig(StrictModel):
    """Worker-local async stage concurrency counts and adaptive settings."""

    minimums: RuntimeStageConcurrencyMinimumsConfig = Field(
        default_factory=RuntimeStageConcurrencyMinimumsConfig
    )
    adaptive: RuntimeStageConcurrencyAdaptiveConfig = Field(
        default_factory=RuntimeStageConcurrencyAdaptiveConfig
    )


class WorkerRuntimeConfig(StrictModel):
    """Worker concurrency settings."""

    stage_concurrency: RuntimeStageConcurrencyConfig = Field(
        default_factory=RuntimeStageConcurrencyConfig
    )


class FallbackSettings(StrictModel):
    """Processing settings inherited by each source."""

    fetch: FetchConfig = Field(default_factory=FetchConfig)
    dns_query: DNSQueryConfig = Field(default_factory=DNSQueryConfig)
    delegation: DelegationConfig = Field(default_factory=DelegationConfig)
    host_resolution: HostResolutionConfig = Field(default_factory=HostResolutionConfig)
    ip_location: IPLocationConfig = Field(default_factory=IPLocationConfig)


class SourceOverrideConfig(StrictModel):
    """User-specified source entry before default merging."""

    id: str
    enabled: bool = True
    input: InputConfig
    fetch: FetchConfig = Field(default_factory=FetchConfig)
    dns_query: DNSQueryConfig = Field(default_factory=DNSQueryConfig)
    delegation: DelegationConfig = Field(default_factory=DelegationConfig)
    host_resolution: HostResolutionConfig = Field(default_factory=HostResolutionConfig)
    ip_location: IPLocationConfig = Field(default_factory=IPLocationConfig)

    @field_validator("id", mode="after")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("source id must be a non-empty string")
        return stripped


class EffectiveSourceConfig(StrictModel):
    """Fully merged source configuration."""

    id: str
    enabled: bool = True
    input: InputConfig
    fetch: FetchConfig = Field(default_factory=FetchConfig)
    dns_query: DNSQueryConfig = Field(default_factory=DNSQueryConfig)
    delegation: DelegationConfig = Field(default_factory=DelegationConfig)
    host_resolution: HostResolutionConfig = Field(default_factory=HostResolutionConfig)
    ip_location: IPLocationConfig = Field(default_factory=IPLocationConfig)


class DomainProcessingConfig(StrictModel):
    """Fallback processing settings and ordered source declarations."""

    fallback_settings: FallbackSettings = Field(default_factory=FallbackSettings)
    sources: list[SourceOverrideConfig] = Field(min_length=1)


class NormalizedDomainProcessingConfig(StrictModel):
    """Fallback settings and effective configuration for each ordered source."""

    fallback_settings: FallbackSettings
    sources: list[EffectiveSourceConfig]

    @model_validator(mode="after")
    def _validate_enabled_sources(self) -> "NormalizedDomainProcessingConfig":
        if not any(source.enabled for source in self.sources):
            raise ValueError("config must include at least one enabled source")
        return self


class RawPipelineConfig(StrictModel):
    """Top-level configuration as supplied in YAML."""

    domain_processing: DomainProcessingConfig
    output: OutputConfig
    manual_inputs: ManualInputsConfig = Field(default_factory=ManualInputsConfig)
    worker_runtime: WorkerRuntimeConfig = Field(default_factory=WorkerRuntimeConfig)


class NormalizedPipelineConfig(StrictModel):
    """Final normalized configuration structure used by the runtime."""

    config_name: str
    config_path: str
    domain_processing: NormalizedDomainProcessingConfig
    output: OutputConfig
    manual_inputs: ManualInputsConfig = Field(default_factory=ManualInputsConfig)
    worker_runtime: WorkerRuntimeConfig
