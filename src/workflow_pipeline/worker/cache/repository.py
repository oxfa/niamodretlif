"""Persistent cache storage for delegation, host resolution, and IP-location data."""

from __future__ import annotations

import base64
import binascii
import dataclasses
import hashlib
import json
import logging
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, Iterable

from pydantic import BaseModel, ConfigDict, StrictStr

from workflow_pipeline.worker.cache.requests import (
    CacheIdentity,
    CacheTimestamps,
    DelegationCacheWriteRequest,
    HostResolutionCacheWriteRequest,
    IpLocationCacheEvidence,
    IpLocationCacheIdentity,
    IpLocationCacheWriteRequest,
    cache_identity_from_mapping,
    delegation_dns_evidence_from_mapping,
    delegation_soa_evidence_from_mapping,
    host_resolution_dns_evidence_from_mapping,
)
from workflow_pipeline.worker.delegation.lookup import (
    DelegationDnsEvidence,
    DelegationSoaEvidence,
)
from workflow_pipeline.worker.host_resolution.lookup import (
    HostResolutionAddressEvidence,
    HostResolutionDnsEvidence,
)

logger = logging.getLogger(__name__)

DELEGATION_TABLE = "delegation_history"
HOST_RESOLUTION_TABLE = "host_resolution_history"
IP_LOCATION_TABLE = "ip_location_history"
CACHE_TABLE_COLUMN_SPECS: dict[str, tuple[tuple[str, str, int], ...]] = {
    DELEGATION_TABLE: (
        ("domain", "TEXT", 1),
        ("resolver_key", "TEXT", 2),
        ("ns_records_exist", "INTEGER", 0),
        ("ns_nodata", "INTEGER", 0),
        ("ns_nxdomain", "INTEGER", 0),
        ("ns_retry_exhausted", "INTEGER", 0),
        ("ns_lookup_error", "INTEGER", 0),
        ("soa_exists", "INTEGER", 0),
        ("soa_absent", "INTEGER", 0),
        ("soa_retry_exhausted", "INTEGER", 0),
        ("no_nameservers", "INTEGER", 0),
        ("nameservers", "TEXT", 0),
        ("checked_at", "TEXT", 0),
        ("expires_at", "TEXT", 0),
    ),
    HOST_RESOLUTION_TABLE: (
        ("host", "TEXT", 1),
        ("resolver_key", "TEXT", 2),
        ("a_exists", "INTEGER", 0),
        ("a_nodata", "INTEGER", 0),
        ("a_nxdomain", "INTEGER", 0),
        ("a_timeout", "INTEGER", 0),
        ("a_servfail", "INTEGER", 0),
        ("canonical_name", "TEXT", 0),
        ("ipv4_addresses", "TEXT", 0),
        ("ipv6_addresses", "TEXT", 0),
        ("checked_at", "TEXT", 0),
        ("expires_at", "TEXT", 0),
    ),
    IP_LOCATION_TABLE: (
        ("provider", "TEXT", 1),
        ("ip", "TEXT", 2),
        ("country_code", "TEXT", 0),
        ("region_code", "TEXT", 0),
        ("region_name", "TEXT", 0),
        ("checked_at", "TEXT", 0),
        ("expires_at", "TEXT", 0),
    ),
}


def _column_names(table_name: str) -> tuple[str, ...]:
    return tuple(
        name
        for name, _declared_type, _primary_key_position in CACHE_TABLE_COLUMN_SPECS[
            table_name
        ]
    )


DELEGATION_COLUMNS = _column_names(DELEGATION_TABLE)
HOST_RESOLUTION_COLUMNS = _column_names(HOST_RESOLUTION_TABLE)
IP_LOCATION_COLUMNS = _column_names(IP_LOCATION_TABLE)


def _cache_schema(connection: sqlite3.Connection) -> dict[tuple[str, str], str | None]:
    return {
        (str(row[0]), str(row[1])): row[2]
        for row in connection.execute(
            "SELECT type, name, sql FROM sqlite_schema "
            "WHERE name NOT GLOB 'sqlite_*' "
            "AND type IN ('table', 'index', 'view', 'trigger')"
        )
    }


def validate_cache_schema(connection: sqlite3.Connection) -> None:
    """Require exactly the current cache tables and column definitions."""
    _validate_cache_schema(connection, _cache_schema(connection))


def _validate_cache_schema(
    connection: sqlite3.Connection, schema: dict[tuple[str, str], str | None]
) -> None:
    # SQLite stores the normalized CREATE statements. An exact match with
    # our own table definitions already establishes the column layout.
    if schema == _CURRENT_CACHE_SCHEMA:
        return

    if schema.keys() != _CURRENT_CACHE_SCHEMA.keys():
        missing = sorted(_CURRENT_CACHE_SCHEMA.keys() - schema.keys())
        unexpected = sorted(schema.keys() - _CURRENT_CACHE_SCHEMA.keys())
        raise sqlite3.DatabaseError(
            f"cache database schema does not match current schema: "
            f"missing={missing!r}, unexpected={unexpected!r}"
        )

    for table_name, column_specs in CACHE_TABLE_COLUMN_SPECS.items():
        expected_columns = tuple(
            (name, declared_type, 1, None, primary_key_position, 0)
            for name, declared_type, primary_key_position in column_specs
        )
        actual_columns = tuple(
            (
                str(row[1]),
                str(row[2]).upper(),
                int(row[3]),
                row[4],
                int(row[5]),
                int(row[6]),
            )
            for row in connection.execute(f"PRAGMA table_xinfo('{table_name}')")
        )
        if actual_columns != expected_columns:
            raise sqlite3.DatabaseError(
                f"cache table {table_name} does not match current schema"
            )


def _cache_table_definitions() -> dict[tuple[str, str], str]:
    statements = {}
    for table_name, column_specs in CACHE_TABLE_COLUMN_SPECS.items():
        definitions = [
            f"{name} {declared_type} NOT NULL"
            for name, declared_type, _primary_key_position in column_specs
        ]
        primary_key_columns = [
            name
            for primary_key_position, name in sorted(
                (primary_key_position, name)
                for name, _declared_type, primary_key_position in column_specs
                if primary_key_position
            )
        ]
        definitions.append(f"PRIMARY KEY ({', '.join(primary_key_columns)})")
        statements["table", table_name] = (
            f"CREATE TABLE {table_name} ({', '.join(definitions)})"
        )
    return statements


_CURRENT_CACHE_SCHEMA = _cache_table_definitions()


def utc_now() -> datetime:
    """Return the current UTC time."""
    return datetime.now(timezone.utc)


def parse_cache_timestamp(raw_value: str) -> datetime:
    """Parse a persisted cache timestamp and normalize it to UTC."""
    parsed = datetime.fromisoformat(raw_value)
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("cache timestamp must include a timezone offset")
    return parsed.astimezone(timezone.utc)


def _parse_string_list(raw_value: str) -> list[str]:
    try:
        payload = json.loads(raw_value)
    except json.JSONDecodeError:
        return []
    if not isinstance(payload, list):
        return []
    return [value for value in payload if isinstance(value, str)]


@dataclasses.dataclass(frozen=True)
class DelegationHistoryRecord:
    """A cached delegation lookup keyed by domain and resolver settings."""

    payload: DelegationCacheWriteRequest

    @property
    def identity(self) -> CacheIdentity:
        """Return the cache row identity."""
        return self.payload.identity

    @property
    def dns(self) -> DelegationDnsEvidence:
        """Return cached NS evidence."""
        return self.payload.dns

    @property
    def soa(self) -> DelegationSoaEvidence:
        """Return cached SOA fallback evidence."""
        return self.payload.soa

    @property
    def no_nameservers(self) -> bool:
        """Return whether cached NS response had no nameserver values."""
        return self.payload.no_nameservers

    @property
    def nameservers(self) -> list[str]:
        """Return cached nameserver values."""
        return self.payload.nameservers

    @property
    def timestamps(self) -> CacheTimestamps:
        """Return cache row timestamps."""
        return self.payload.timestamps

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> "DelegationHistoryRecord":
        """Build a delegation cache record from one SQLite row."""
        return cls(
            payload=DelegationCacheWriteRequest(
                identity=cache_identity_from_mapping(row, name_field="domain"),
                dns=delegation_dns_evidence_from_mapping(row),
                soa=delegation_soa_evidence_from_mapping(row),
                no_nameservers=bool(row["no_nameservers"]),
                nameservers=_parse_string_list(str(row["nameservers"])),
                timestamps=CacheTimestamps(
                    checked_at=parse_cache_timestamp(str(row["checked_at"])),
                    expires_at=parse_cache_timestamp(str(row["expires_at"])),
                ),
            ),
        )

    def is_expired(self, now: datetime) -> bool:
        """Return whether this cache row has expired."""
        return self.timestamps.effective_expires_at() <= now


@dataclasses.dataclass(frozen=True)
class HostResolutionHistoryRecord:
    """A cached host-resolution lookup keyed by host and resolver settings."""

    identity: CacheIdentity
    dns: HostResolutionDnsEvidence
    addresses: HostResolutionAddressEvidence
    timestamps: CacheTimestamps

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> "HostResolutionHistoryRecord":
        """Build a host-resolution cache record from one SQLite row."""
        return cls(
            identity=cache_identity_from_mapping(row, name_field="host"),
            dns=host_resolution_dns_evidence_from_mapping(row),
            addresses=HostResolutionAddressEvidence(
                canonical_name=str(row["canonical_name"]),
                ipv4_addresses=_parse_string_list(str(row["ipv4_addresses"])),
                ipv6_addresses=_parse_string_list(str(row["ipv6_addresses"])),
            ),
            timestamps=CacheTimestamps(
                checked_at=parse_cache_timestamp(str(row["checked_at"])),
                expires_at=parse_cache_timestamp(str(row["expires_at"])),
            ),
        )

    def is_expired(self, now: datetime) -> bool:
        """Return whether this cache row has expired."""
        return self.timestamps.effective_expires_at() <= now


@dataclasses.dataclass(frozen=True)
class IpLocationHistoryRecord:
    """A cached IP-location lookup record."""

    identity: IpLocationCacheIdentity
    evidence: IpLocationCacheEvidence
    timestamps: CacheTimestamps

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> "IpLocationHistoryRecord":
        """Build an IP-location cache record from one SQLite row."""
        return cls(
            identity=IpLocationCacheIdentity(
                provider=str(row["provider"]),
                ip=str(row["ip"]),
            ),
            evidence=IpLocationCacheEvidence(
                country_code=str(row["country_code"]),
                region_code=str(row["region_code"]),
                region_name=str(row["region_name"]),
            ),
            timestamps=CacheTimestamps(
                checked_at=parse_cache_timestamp(str(row["checked_at"])),
                expires_at=parse_cache_timestamp(str(row["expires_at"])),
            ),
        )

    def is_expired(self, now: datetime) -> bool:
        """Return whether this cache row has expired."""
        return self.timestamps.effective_expires_at() <= now


class CacheRepository:
    """Persistent SQLite-backed cache for DNS and IP-location results."""

    def __init__(
        self, path: Path, connection: sqlite3.Connection, *, allow_create: bool = True
    ) -> None:
        self.path = path
        self._connection = connection
        self._connection.row_factory = sqlite3.Row
        self._initialize_schema(allow_create=allow_create)

    @classmethod
    def load(cls, path: Path) -> "CacheRepository":
        """Open the SQLite cache, initializing a new file or validating its schema."""
        path.parent.mkdir(parents=True, exist_ok=True)
        path_existed_before_open = path.exists()
        connection = sqlite3.connect(path, check_same_thread=False)
        try:
            return cls(path, connection, allow_create=not path_existed_before_open)
        except Exception:
            connection.close()
            raise

    def _initialize_schema(self, *, allow_create: bool) -> None:
        schema = _cache_schema(self._connection)
        if not schema and allow_create:
            for statement in _CURRENT_CACHE_SCHEMA.values():
                self._connection.execute(statement)
        else:
            _validate_cache_schema(self._connection, schema)
        self._connection.execute("PRAGMA journal_mode=WAL")
        self._connection.execute("PRAGMA synchronous=NORMAL")
        self._connection.commit()

    def put_delegation(self, request: DelegationCacheWriteRequest) -> None:
        """Store one delegation lookup result."""
        expires_at = request.timestamps.effective_expires_at()
        self._connection.execute(
            f"""
            INSERT OR REPLACE INTO {DELEGATION_TABLE} (
                domain, resolver_key, ns_records_exist, ns_nodata, ns_nxdomain,
                ns_retry_exhausted, ns_lookup_error, soa_exists, soa_absent,
                soa_retry_exhausted, no_nameservers, nameservers, checked_at, expires_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                request.identity.name,
                request.identity.resolver_key,
                int(request.dns.ns_records_exist),
                int(request.dns.ns_nodata),
                int(request.dns.ns_nxdomain),
                int(request.dns.ns_retry_exhausted),
                int(request.dns.ns_lookup_error),
                int(request.soa.soa_exists),
                int(request.soa.soa_absent),
                int(request.soa.soa_retry_exhausted),
                int(request.no_nameservers),
                json.dumps(request.nameservers, sort_keys=True),
                request.timestamps.checked_at.isoformat(),
                expires_at.isoformat(),
            ),
        )
        self._connection.commit()

    def put_host_resolution(self, request: HostResolutionCacheWriteRequest) -> None:
        """Store one host-resolution lookup result."""
        expires_at = request.timestamps.effective_expires_at()
        self._connection.execute(
            f"""
            INSERT OR REPLACE INTO {HOST_RESOLUTION_TABLE} (
                host, resolver_key, a_exists, a_nodata, a_nxdomain, a_timeout,
                a_servfail, canonical_name, ipv4_addresses, ipv6_addresses,
                checked_at, expires_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                request.identity.name,
                request.identity.resolver_key,
                int(request.dns.a_exists),
                int(request.dns.a_nodata),
                int(request.dns.a_nxdomain),
                int(request.dns.a_timeout),
                int(request.dns.a_servfail),
                request.addresses.canonical_name or "",
                json.dumps(request.addresses.ipv4_addresses, sort_keys=True),
                json.dumps(request.addresses.ipv6_addresses, sort_keys=True),
                request.timestamps.checked_at.isoformat(),
                expires_at.isoformat(),
            ),
        )
        self._connection.commit()

    def put_ip_location(self, request: IpLocationCacheWriteRequest) -> None:
        """Store one IP-location lookup result."""
        expires_at = request.timestamps.effective_expires_at()
        self._connection.execute(
            f"""
            INSERT OR REPLACE INTO {IP_LOCATION_TABLE} (
                provider, ip, country_code, region_code, region_name, checked_at, expires_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                request.identity.provider,
                request.identity.ip,
                request.evidence.country_code,
                request.evidence.region_code,
                request.evidence.region_name,
                request.timestamps.checked_at.isoformat(),
                expires_at.isoformat(),
            ),
        )
        self._connection.commit()

    def replace_cache_table_rows(
        self,
        *,
        delegation_rows: Iterable[sqlite3.Row],
        host_resolution_rows: Iterable[sqlite3.Row],
        ip_location_rows: Iterable[sqlite3.Row],
    ) -> None:
        """Replace all physical cache tables with already-merged SQLite rows."""
        self._connection.execute(f"DELETE FROM {DELEGATION_TABLE}")
        self._connection.execute(f"DELETE FROM {HOST_RESOLUTION_TABLE}")
        self._connection.execute(f"DELETE FROM {IP_LOCATION_TABLE}")
        for row in delegation_rows:
            self._connection.execute(
                f"""
                INSERT OR REPLACE INTO {DELEGATION_TABLE} (
                    domain, resolver_key, ns_records_exist, ns_nodata, ns_nxdomain,
                    ns_retry_exhausted, ns_lookup_error, soa_exists, soa_absent,
                    soa_retry_exhausted, no_nameservers, nameservers, checked_at,
                    expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                tuple(row[column] for column in DELEGATION_COLUMNS),
            )
        for row in host_resolution_rows:
            self._connection.execute(
                f"""
                INSERT OR REPLACE INTO {HOST_RESOLUTION_TABLE} (
                    host, resolver_key, a_exists, a_nodata, a_nxdomain, a_timeout,
                    a_servfail, canonical_name, ipv4_addresses, ipv6_addresses,
                    checked_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                tuple(row[column] for column in HOST_RESOLUTION_COLUMNS),
            )
        for row in ip_location_rows:
            self._connection.execute(
                f"""
                INSERT OR REPLACE INTO {IP_LOCATION_TABLE} (
                    provider, ip, country_code, region_code, region_name, checked_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                tuple(row[column] for column in IP_LOCATION_COLUMNS),
            )
        self._connection.commit()

    def close(self) -> None:
        """Close the cache database."""
        self._connection.close()


@dataclasses.dataclass
class CacheMergeRows:
    """Merged cache rows keyed by each table's identity columns."""

    delegation: dict[tuple[str, ...], sqlite3.Row] = dataclasses.field(
        default_factory=dict
    )
    host_resolution: dict[tuple[str, ...], sqlite3.Row] = dataclasses.field(
        default_factory=dict
    )
    ip_location: dict[tuple[str, ...], sqlite3.Row] = dataclasses.field(
        default_factory=dict
    )


@dataclasses.dataclass
class CacheMergeCounts:
    """Aggregate cache merge outcome counters."""

    candidate_cache_count: int
    merged_cache_count: int = 0
    missing_cache_count: int = 0
    invalid_cache_count: int = 0


class CacheMerger:
    """Merge Worker cache snapshots into a new SQLite database."""

    def merge(
        self, *, source_paths: Iterable[Path], target_path: Path
    ) -> dict[str, Any]:
        """Publish a new cache containing only rows from the supplied databases."""
        candidate_source_paths = list(source_paths)
        rows = CacheMergeRows()
        counts = CacheMergeCounts(candidate_cache_count=len(candidate_source_paths))
        for cache_path in candidate_source_paths:
            self.merge_candidate_cache(rows=rows, counts=counts, cache_path=cache_path)

        target_path.parent.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=target_path.parent) as temporary:
            merged_path = Path(temporary) / target_path.name
            with closing(CacheRepository.load(merged_path)) as merged_cache:
                merged_cache.replace_cache_table_rows(
                    delegation_rows=rows.delegation.values(),
                    host_resolution_rows=rows.host_resolution.values(),
                    ip_location_rows=rows.ip_location.values(),
                )
            # An existing SQLite journal belongs to the previous database.
            journals = (
                target_path.with_name(target_path.name + suffix)
                for suffix in ("-journal", "-wal", "-shm")
            )
            if any(path.exists() or path.is_symlink() for path in journals):
                raise ValueError(
                    f"Cannot replace merged cache with an SQLite journal: {target_path}"
                )
            merged_path.replace(target_path)

        logger.debug(
            "Finished cache merge into %s with delegation_rows=%d "
            "host_resolution_rows=%d ip_location_rows=%d "
            "merged_cache_count=%d missing_cache_count=%d invalid_cache_count=%d",
            target_path,
            len(rows.delegation),
            len(rows.host_resolution),
            len(rows.ip_location),
            counts.merged_cache_count,
            counts.missing_cache_count,
            counts.invalid_cache_count,
        )
        return {
            "candidate_cache_count": counts.candidate_cache_count,
            "merged_cache_count": counts.merged_cache_count,
            "missing_cache_count": counts.missing_cache_count,
            "invalid_cache_count": counts.invalid_cache_count,
            "final_cache_path": target_path.as_posix(),
        }

    def merge_candidate_cache(
        self,
        *,
        rows: CacheMergeRows,
        counts: CacheMergeCounts,
        cache_path: Path,
    ) -> None:
        """Merge one worker cache candidate and update outcome counts."""
        if not cache_path.exists():
            counts.missing_cache_count += 1
            logger.debug("Skipping missing worker cache %s", cache_path)
            return
        candidate_rows = CacheMergeRows()
        try:
            row_counts = self.merge_source_cache_rows(
                rows=candidate_rows, cache_path=cache_path
            )
        except sqlite3.DatabaseError as exc:
            counts.invalid_cache_count += 1
            logger.warning("Skipping invalid worker cache %s: %s", cache_path, exc)
            return
        for target_rows, source_rows in (
            (rows.delegation, candidate_rows.delegation),
            (rows.host_resolution, candidate_rows.host_resolution),
            (rows.ip_location, candidate_rows.ip_location),
        ):
            for key, candidate_row in source_rows.items():
                target_rows[key] = self.choose_cache_row(
                    target_rows.get(key), candidate_row
                )
        counts.merged_cache_count += 1
        logger.debug(
            "Merged worker cache %s with delegation_rows=%d "
            "host_resolution_rows=%d ip_location_rows=%d",
            cache_path,
            row_counts[DELEGATION_TABLE],
            row_counts[HOST_RESOLUTION_TABLE],
            row_counts[IP_LOCATION_TABLE],
        )

    def merge_source_cache_rows(
        self, *, rows: CacheMergeRows, cache_path: Path
    ) -> dict[str, int]:
        """Merge all cache tables from one SQLite cache path."""
        row_counts = {
            DELEGATION_TABLE: 0,
            HOST_RESOLUTION_TABLE: 0,
            IP_LOCATION_TABLE: 0,
        }
        if not cache_path.exists():
            return row_counts

        connection = sqlite3.connect(cache_path)
        connection.row_factory = sqlite3.Row
        try:
            validate_cache_schema(connection)
            row_counts = {
                DELEGATION_TABLE: self.merge_cache_table(
                    rows_by_key=rows.delegation,
                    connection=connection,
                    source_path=cache_path,
                    table_name=DELEGATION_TABLE,
                    key_columns=("domain", "resolver_key"),
                ),
                HOST_RESOLUTION_TABLE: self.merge_cache_table(
                    rows_by_key=rows.host_resolution,
                    connection=connection,
                    source_path=cache_path,
                    table_name=HOST_RESOLUTION_TABLE,
                    key_columns=("host", "resolver_key"),
                ),
                IP_LOCATION_TABLE: self.merge_cache_table(
                    rows_by_key=rows.ip_location,
                    connection=connection,
                    source_path=cache_path,
                    table_name=IP_LOCATION_TABLE,
                    key_columns=("provider", "ip"),
                ),
            }
        finally:
            connection.close()
        logger.debug(
            "Read cache rows from %s with delegation_rows=%d "
            "host_resolution_rows=%d ip_location_rows=%d",
            cache_path,
            row_counts[DELEGATION_TABLE],
            row_counts[HOST_RESOLUTION_TABLE],
            row_counts[IP_LOCATION_TABLE],
        )
        return row_counts

    def choose_cache_row(
        self, existing: sqlite3.Row | None, candidate: sqlite3.Row
    ) -> sqlite3.Row:
        """Choose the deterministic winning row for one cache identity."""
        candidate_key = (
            parse_cache_timestamp(str(candidate["checked_at"])),
            parse_cache_timestamp(str(candidate["expires_at"])),
            json.dumps([candidate[column] for column in candidate.keys()], default=str),
        )
        if existing is None:
            return candidate
        existing_key = (
            parse_cache_timestamp(str(existing["checked_at"])),
            parse_cache_timestamp(str(existing["expires_at"])),
            json.dumps([existing[column] for column in existing.keys()], default=str),
        )
        return candidate if candidate_key >= existing_key else existing

    def merge_cache_table(
        self,
        *,
        rows_by_key: dict[tuple[str, ...], sqlite3.Row],
        connection: sqlite3.Connection,
        source_path: Path,
        table_name: str,
        key_columns: tuple[str, ...],
    ) -> int:
        """Merge one physical cache table from a SQLite cache file."""
        row_count = 0
        for row in connection.execute(f"SELECT * FROM {table_name}"):
            key = tuple(str(row[column]) for column in key_columns)
            try:
                rows_by_key[key] = self.choose_cache_row(rows_by_key.get(key), row)
            except ValueError as exc:
                logger.warning(
                    "Skipping cache row with invalid timestamp in %s table %s "
                    "for key %s: %s",
                    source_path,
                    table_name,
                    key,
                    exc,
                )
                continue
            row_count += 1
        return row_count


class CacheSnapshot(BaseModel):
    """Opaque cache payload carried by a Worker result."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    sqlite_base64: StrictStr
    sha256: StrictStr


def snapshot_worker_cache(path: Path) -> CacheSnapshot | None:
    """Back up committed state, including any pages still in the WAL."""
    if not path.is_file():
        return None
    try:
        with TemporaryDirectory(dir=path.parent) as temporary:
            snapshot = Path(temporary) / "snapshot.sqlite3"
            with closing(
                sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
            ) as source:
                with closing(sqlite3.connect(snapshot)) as target:
                    source.backup(target)
                    target.execute("PRAGMA journal_mode=DELETE")
            payload = snapshot.read_bytes()
    except (OSError, sqlite3.Error) as exc:
        logger.warning("Worker cache snapshot unavailable for %s: %s", path, exc)
        return None
    return CacheSnapshot(
        sqlite_base64=base64.b64encode(payload).decode("ascii"),
        sha256=hashlib.sha256(payload).hexdigest(),
    )


def merge_worker_caches(
    payloads: Iterable[CacheSnapshot | None],
    *,
    target_path: Path,
) -> dict[str, Any]:
    """Merge valid snapshots, counting corrupt and missing candidates separately."""
    merger = CacheMerger()
    target_path.parent.mkdir(parents=True, exist_ok=True)
    invalid = 0
    with TemporaryDirectory(dir=target_path.parent) as temporary:
        paths: list[Path] = []
        for index, snapshot in enumerate(payloads):
            path = Path(temporary) / f"{index}.sqlite3"
            if snapshot is not None:
                try:
                    data = base64.b64decode(snapshot.sqlite_base64, validate=True)
                    if hashlib.sha256(data).hexdigest() != snapshot.sha256:
                        raise ValueError("snapshot checksum mismatch")
                except (binascii.Error, ValueError) as exc:
                    logger.warning(
                        "Skipping invalid worker cache candidate %d: %s", index, exc
                    )
                    invalid += 1
                    continue
                path.write_bytes(data)
            paths.append(path)
        summary = merger.merge(source_paths=paths, target_path=target_path)
    summary["candidate_cache_count"] += invalid
    summary["invalid_cache_count"] += invalid
    return summary
