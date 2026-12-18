"""DNS checker factory owned by the worker runtime."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from workflow_pipeline.worker.delegation.lookup import (
    DelegationChecker,
    DelegationCheckerRequest,
)
from workflow_pipeline.worker.dns_query.lookup import DNSCheckerBaseRequest
from workflow_pipeline.worker.dns_query.query_coordinator import DNSQueryCoordinatorState
from workflow_pipeline.worker.host_resolution.lookup import (
    HostResolutionChecker,
    HostResolutionCheckerRequest,
)


def _copy_dns_profile_settings(value: Any) -> Any:
    """Copy shared settings into the dicts and lists used by DNS checkers."""
    if isinstance(value, Mapping):
        return {key: _copy_dns_profile_settings(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [_copy_dns_profile_settings(item) for item in value]
    return value


def _base_checker_request(dns_query: Mapping[str, Any]) -> DNSCheckerBaseRequest:
    """Translate shared DNS settings into the checkers' construction inputs."""
    return DNSCheckerBaseRequest(
        default_resolvers=dns_query.get("default_resolvers"),
        timeout=float(dns_query.get("timeout", 5.0)),
        retry_backoff_base_seconds=float(
            dns_query.get("retry_backoff_base_seconds", 1.0)
        ),
        query_rate_limit=dns_query.get("query_rate_limit", {}),
    )


class RuntimeDNSCheckerFactory:
    """Build the DNS checker for one Worker stage."""

    def __init__(
        self, *, coordinator_state: DNSQueryCoordinatorState | None = None
    ) -> None:
        self._coordinator_state = coordinator_state

    def build_delegation(
        self, profile: Mapping[str, Any]
    ) -> DelegationChecker:
        """Build a delegation checker from an effective delegation profile."""
        config = self.config_for_delegation_profile(profile)
        delegation = config["delegation"]
        return DelegationChecker(
            DelegationCheckerRequest(
                base=_base_checker_request(config["dns_query"]),
                delegation_dns=delegation,
                delegation_retry_attempts=int(delegation.get("retry_attempts", 3)),
            ),
            coordinator_state=self._coordinator_state,
        )

    def build_host_resolution(
        self, profile: Mapping[str, Any]
    ) -> HostResolutionChecker:
        """Build a host-resolution checker from an effective input profile."""
        config = self.config_for_host_resolution_profile(profile)
        host_resolution = config["host_resolution"]
        return HostResolutionChecker(
            HostResolutionCheckerRequest(
                base=_base_checker_request(config["dns_query"]),
                host_resolution_dns=host_resolution,
                host_retry_attempts=int(host_resolution.get("retry_attempts", 3)),
            ),
            coordinator_state=self._coordinator_state,
        )

    @staticmethod
    def config_for_delegation_profile(
        delegation_profile: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Build a checker config from one effective delegation profile."""
        return {
            "dns_query": _copy_dns_profile_settings(delegation_profile["dns_query"]),
            "delegation": _copy_dns_profile_settings(delegation_profile["delegation"]),
        }

    @staticmethod
    def config_for_host_resolution_profile(
        host_profile: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Build a checker config from one effective input-domain host profile."""
        dns_query = {
            "default_resolvers": _copy_dns_profile_settings(host_profile["resolvers"]),
            "timeout": host_profile["timeout"],
            "retry_backoff_base_seconds": host_profile[
                "retry_backoff_base_seconds"
            ],
            "query_rate_limit": _copy_dns_profile_settings(
                host_profile["query_rate_limit"]
            ),
        }
        host_resolution = {
            "resolvers": list(dns_query["default_resolvers"]),
            "timeout": host_profile["timeout"],
            "retry_backoff_base_seconds": host_profile[
                "retry_backoff_base_seconds"
            ],
            "query_rate_limit": dict(dns_query["query_rate_limit"]),
            "retry_attempts": host_profile["retry_attempts"],
            "ecs": dict(host_profile["ecs"]),
        }
        return {
            "dns_query": dns_query,
            "host_resolution": host_resolution,
        }
