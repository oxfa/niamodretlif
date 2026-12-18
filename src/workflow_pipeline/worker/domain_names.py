"""Domain syntax and strict public-suffix identities shared by pipeline stages."""

from __future__ import annotations

import logging
import re
from functools import cached_property

from workflow_pipeline.worker.public_suffix import (
    PublicSuffixSnapshot,
    current_public_suffix_snapshot,
)

log = logging.getLogger(__name__)


class DomainSyntax:
    """Normalize domain tokens and validate canonical domain identities."""

    domain_regex = re.compile(
        r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$"
    )
    single_label_regex = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$")

    @cached_property
    def public_suffix_snapshot(self) -> PublicSuffixSnapshot:
        """Pin this parser's first suffix lookup to the active snapshot."""
        return current_public_suffix_snapshot()

    def normalize(self, host: str) -> str:
        """Return a lowercase ASCII domain token or an empty string."""
        host = host.lower().rstrip(".")
        try:
            return host.encode("idna").decode("ascii")
        except UnicodeError:
            return ""

    def is_valid_syntax(self, domain: str) -> bool:
        """Return whether a normalized domain has valid label structure."""
        if len(domain) > 253 or not domain:
            return False
        return bool(
            self.domain_regex.match(domain) or self.single_label_regex.match(domain)
        )

    def looks_like_domain(self, value: str) -> bool:
        """Return whether a raw token normalizes to a valid domain."""
        normalized = self.normalize(value)
        return bool(normalized) and self.is_valid_syntax(normalized)

    def matches_identity(self, host: str, registrable_domain: str | None) -> bool:
        """Require a canonical host with the supplied registrable domain under strict PSL rules."""
        if host != self.normalize(host.strip()) or not self.is_valid_syntax(host):
            return False
        parts = public_suffix_parts(host, snapshot=self.public_suffix_snapshot)
        return parts is not None and parts[1] == registrable_domain


def public_suffix_parts(
    normalized: str, *, snapshot: PublicSuffixSnapshot | None = None,
) -> tuple[str, str | None] | None:
    """Return strict PSL suffix and nullable registrable domain."""
    index = (snapshot or current_public_suffix_snapshot()).index()
    try:
        public_suffix = index.get_tld(normalized, strict=True)
        sld = index.get_sld(normalized, strict=True)
    except (ValueError, TypeError) as exc:
        log.debug("Skipped (publicsuffix2 error for %r): %s", normalized, exc)
        return None

    if public_suffix is None:
        log.debug("Skipped (no strict public suffix match): %s", normalized)
        return None
    suffix = str(public_suffix)
    registrable_domain = None if normalized == suffix else sld
    return suffix, None if registrable_domain is None else str(registrable_domain)
