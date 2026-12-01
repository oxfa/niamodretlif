"""Per-source processing and runtime settings owned by Worker."""

from __future__ import annotations

import ipaddress
import math
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

from workflow_pipeline.worker.dns_query.policy import DNSConfigPolicy
from workflow_pipeline.worker.ip_location.policy import IPLocationConfigPolicy
from workflow_pipeline.worker.runtime.constants import (
    DELEGATION_STAGE_CONCURRENCY,
    DNS_HOST_RESOLUTION_STAGE_CONCURRENCY,
    IP_LOCATION_STAGE_CONCURRENCY,
)
from workflow_pipeline.worker.runtime.stage_concurrency import RuntimeStageConcurrencyAdaptiveConfig


class IpLocationMatchList(BaseModel, extra="forbid"):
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


class LocationPolicyConfig(BaseModel, extra="forbid"):
    """IP-location policy settings."""

    enabled: bool = False
    match_scope: Literal["all_ips", "any_ip"] = "all_ips"
    include: IpLocationMatchList = Field(default_factory=IpLocationMatchList)
    exclude: IpLocationMatchList = Field(default_factory=IpLocationMatchList)


class IPLocationConfig(BaseModel, extra="forbid"):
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


class DNSProviderRateLimitConfig(BaseModel, extra="forbid"):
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


class DNSRateLimitProvidersConfig(BaseModel, extra="forbid"):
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


class DNSQueryRateLimitConfig(BaseModel, extra="forbid"):
    """DNS query rate limiting settings."""

    enabled: bool = True
    providers: DNSRateLimitProvidersConfig = Field(
        default_factory=DNSRateLimitProvidersConfig
    )


class DNSResolverConfig(BaseModel, extra="forbid"):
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


class DNSECSConfig(BaseModel, extra="forbid"):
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


class DNSStageResolverConfig(BaseModel, extra="forbid"):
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


class DelegationTTLConfig(BaseModel, extra="forbid"):
    """Delegation cache TTLs."""

    actionable: int = 7
    unactionable: int = 1

    @field_validator("actionable", "unactionable", mode="after")
    @classmethod
    def _validate_ttl_days(cls, value: int) -> int:
        if value < 0:
            raise ValueError("delegation cache TTL values must be >= 0")
        return value


class HostResolutionTTLConfig(BaseModel, extra="forbid"):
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


class DNSQueryConfig(BaseModel, extra="forbid"):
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


class RuntimeStageConcurrencyMinimumsConfig(BaseModel, extra="forbid"):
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


class RuntimeStageConcurrencyConfig(BaseModel, extra="forbid"):
    """Worker-local async stage concurrency counts and adaptive settings."""

    minimums: RuntimeStageConcurrencyMinimumsConfig = Field(
        default_factory=RuntimeStageConcurrencyMinimumsConfig
    )
    adaptive: RuntimeStageConcurrencyAdaptiveConfig = Field(
        default_factory=RuntimeStageConcurrencyAdaptiveConfig
    )


class WorkerRuntimeConfig(BaseModel, extra="forbid"):
    """Worker concurrency settings."""

    stage_concurrency: RuntimeStageConcurrencyConfig = Field(
        default_factory=RuntimeStageConcurrencyConfig
    )


class WorkerSourceSettings(BaseModel, extra="forbid"):
    """Worker processing settings that can vary per source."""

    dns_query: DNSQueryConfig = Field(default_factory=DNSQueryConfig)
    delegation: DelegationConfig = Field(default_factory=DelegationConfig)
    host_resolution: HostResolutionConfig = Field(default_factory=HostResolutionConfig)
    ip_location: IPLocationConfig = Field(default_factory=IPLocationConfig)

    def effective_payload(self, *, source_id: str) -> dict[str, Any]:
        """Apply Worker defaults that depend on the merged source settings."""
        settings = self.model_dump()
        ip_location = settings["ip_location"]
        host_resolution = settings["host_resolution"]
        if host_resolution["enabled"] is None:
            host_resolution["enabled"] = ip_location["enabled"]
        policy = IPLocationConfigPolicy()
        policy.inject_effective_fields(ip_location)
        policy.validate_ip_locationjs_region_rules(
            ip_location, source_label=f"sources[{source_id!r}]"
        )
        return settings


class WorkerConfig(BaseModel, extra="forbid"):
    """Worker-local runtime settings and per-source processing defaults."""

    defaults: WorkerSourceSettings = Field(default_factory=WorkerSourceSettings)
    runtime: WorkerRuntimeConfig = Field(default_factory=WorkerRuntimeConfig)
