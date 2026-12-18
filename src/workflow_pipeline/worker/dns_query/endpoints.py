"""DNS resolver endpoint construction and provider identification."""

import dataclasses
from typing import Any

import dns.edns
import dns.resolver

PROVIDER_SYSTEM_RESOLVER = "system_resolver"
PROVIDER_GOOGLE_PUBLIC_DNS = "google_public_dns"
PROVIDER_QUAD9_ECS_PUBLIC_DNS = "quad9_ecs_public_dns"
PROVIDER_CLOUDFLARE_PUBLIC_DNS = "cloudflare_public_dns"
PROVIDER_OPENDNS_PUBLIC_DNS = "opendns_public_dns"
PROVIDER_CONTROLD_UNFILTERED_PUBLIC_DNS = "controld_unfiltered_public_dns"
PROVIDER_DNS_SB_PUBLIC_DNS = "dns_sb_public_dns"
PROVIDER_UNRECOGNIZED_RESOLVER = "unrecognized_resolver"
SYSTEM_NAMESERVER = "system_resolver"

GOOGLE_PUBLIC_DNS_NAMESERVERS = frozenset({"8.8.8.8", "8.8.4.4"})
QUAD9_ECS_PUBLIC_DNS_NAMESERVERS = frozenset({"9.9.9.11", "149.112.112.11"})
CLOUDFLARE_PUBLIC_DNS_NAMESERVERS = frozenset({"1.1.1.1", "1.0.0.1"})
OPENDNS_NAMESERVERS = frozenset({"208.67.222.222", "208.67.220.220"})
CONTROLD_UNFILTERED_PUBLIC_DNS_NAMESERVERS = frozenset({"76.76.2.0", "76.76.10.0"})
DNS_SB_PUBLIC_NAMESERVERS = frozenset({"185.222.222.222", "45.11.45.11"})


@dataclasses.dataclass(frozen=True)
class DNSEndpoint:
    """One concrete resolver endpoint in a DNS resolver pool."""

    provider: str
    address: str | None
    resolver: Any
    weight: int = 1


def provider_for_nameserver(nameserver: str | None) -> str:
    """Return the normalized provider id for one resolver address."""
    if nameserver is None or nameserver == SYSTEM_NAMESERVER:
        return PROVIDER_SYSTEM_RESOLVER
    for provider, provider_nameservers in _PUBLIC_DNS_PROVIDER_NAMESERVERS:
        if nameserver in provider_nameservers:
            return provider
    return PROVIDER_UNRECOGNIZED_RESOLVER


_PUBLIC_DNS_PROVIDER_NAMESERVERS = (
    (PROVIDER_GOOGLE_PUBLIC_DNS, GOOGLE_PUBLIC_DNS_NAMESERVERS),
    (PROVIDER_QUAD9_ECS_PUBLIC_DNS, QUAD9_ECS_PUBLIC_DNS_NAMESERVERS),
    (PROVIDER_CLOUDFLARE_PUBLIC_DNS, CLOUDFLARE_PUBLIC_DNS_NAMESERVERS),
    (PROVIDER_OPENDNS_PUBLIC_DNS, OPENDNS_NAMESERVERS),
    (
        PROVIDER_CONTROLD_UNFILTERED_PUBLIC_DNS,
        CONTROLD_UNFILTERED_PUBLIC_DNS_NAMESERVERS,
    ),
    (PROVIDER_DNS_SB_PUBLIC_DNS, DNS_SB_PUBLIC_NAMESERVERS),
)


def build_dns_resolver(
    *,
    nameserver: str | None,
    timeout: float,
    ecs: dict[str, Any],
) -> dns.resolver.Resolver:
    """Build a dnspython resolver for one endpoint."""
    resolver = dns.resolver.Resolver(configure=True)
    if nameserver is not None and nameserver != SYSTEM_NAMESERVER:
        resolver.nameservers = [nameserver]
    resolver.timeout = timeout
    resolver.lifetime = timeout
    if ecs.get("enabled"):
        subnet = str(ecs.get("subnet", "")).strip()
        if subnet:
            network_address, prefix = subnet.split("/", 1)
            resolver.use_edns(
                edns=0,
                options=[
                    dns.edns.ECSOption(
                        address=network_address,
                        srclen=int(prefix),
                        scopelen=int(ecs.get("scope_prefix_length", 0)),
                    )
                ],
            )
    return resolver


def build_dns_endpoint(
    *,
    nameserver: str | None,
    timeout: float,
    ecs: dict[str, Any],
    weight: int = 1,
) -> DNSEndpoint:
    """Build one resolver endpoint from normalized DNS settings."""
    endpoint_address = None if nameserver == SYSTEM_NAMESERVER else nameserver
    return DNSEndpoint(
        provider=provider_for_nameserver(nameserver),
        address=endpoint_address,
        resolver=build_dns_resolver(nameserver=nameserver, timeout=timeout, ecs=ecs),
        weight=max(1, int(weight)),
    )
