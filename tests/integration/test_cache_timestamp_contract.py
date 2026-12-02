"""Strict timezone contract for persisted cache timestamps."""

from __future__ import annotations

import asyncio
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

import pytest

from workflow_pipeline.worker.cache.repository import (
    DELEGATION_COLUMNS,
    DELEGATION_TABLE,
    HOST_RESOLUTION_TABLE,
    IP_LOCATION_TABLE,
    CacheMergeCounts,
    CacheMerger,
    CacheMergeRows,
    CacheRepository,
    merge_worker_caches,
    parse_cache_timestamp,
    snapshot_worker_cache,
)
from workflow_pipeline.worker.cache.requests import CacheTimestamps
from workflow_pipeline.worker.cache.service import AsyncCacheService, CacheFetchRequest


def _write_delegation_cache_row(
    path: Path, *, checked_at: str, expires_at: str
) -> None:
    repository = CacheRepository.load(path)
    repository.close()
    values = {
        "domain": "example.com",
        "resolver_key": "resolver",
        "ns_records_exist": 1,
        "ns_nodata": 0,
        "ns_nxdomain": 0,
        "ns_retry_exhausted": 0,
        "ns_lookup_error": 0,
        "soa_exists": 1,
        "soa_absent": 0,
        "soa_retry_exhausted": 0,
        "no_nameservers": 0,
        "nameservers": "[]",
        "checked_at": checked_at,
        "expires_at": expires_at,
    }
    connection = sqlite3.connect(path)
    try:
        connection.execute(
            f"INSERT OR REPLACE INTO {DELEGATION_TABLE} "
            f"({', '.join(DELEGATION_COLUMNS)}) "
            f"VALUES ({', '.join('?' for _ in DELEGATION_COLUMNS)})",
            tuple(values[column] for column in DELEGATION_COLUMNS),
        )
        connection.commit()
    finally:
        connection.close()


def _add_unexpected_cache_column(path: Path) -> None:
    connection = sqlite3.connect(path)
    try:
        connection.execute(
            f"ALTER TABLE {DELEGATION_TABLE} ADD COLUMN unexpected_value TEXT"
        )
        connection.commit()
    finally:
        connection.close()


def _remove_delegation_identity_key(path: Path) -> None:
    connection = sqlite3.connect(path)
    try:
        columns = connection.execute(
            f"PRAGMA table_xinfo('{DELEGATION_TABLE}')"
        ).fetchall()
        definitions = [
            f"{row[1]} {row[2]} NOT NULL"
            for row in columns
            if int(row[6]) == 0
        ]
        connection.execute(
            f"CREATE TABLE delegation_history_without_key ({', '.join(definitions)})"
        )
        connection.execute(f"DROP TABLE {DELEGATION_TABLE}")
        connection.execute(
            "ALTER TABLE delegation_history_without_key "
            f"RENAME TO {DELEGATION_TABLE}"
        )
        connection.commit()
    finally:
        connection.close()


def test_embedded_snapshot_preserves_committed_rows_still_in_wal(tmp_path):
    """Verify embedded snapshot preserves committed rows still in wal."""
    source = tmp_path / "overlay.sqlite3"
    CacheRepository.load(source).close()
    with closing(sqlite3.connect(source)) as keeper:
        assert keeper.execute("PRAGMA journal_mode").fetchone() == ("wal",)
        keeper.execute("SELECT count(*) FROM delegation_history").fetchone()
        _write_delegation_cache_row(
            source, checked_at="2026-11-22T00:00:00Z", expires_at="2026-11-23T00:00:00Z",
        )
        assert source.with_name(source.name + "-wal").stat().st_size > 32
        snapshot = snapshot_worker_cache(source)
    assert snapshot is not None

    baseline = tmp_path / "baseline.sqlite3"
    result = merge_worker_caches([snapshot], target_path=baseline)
    assert result["merged_cache_count"] == 1
    with closing(sqlite3.connect(baseline)) as connection:
        assert connection.execute("SELECT domain FROM delegation_history").fetchall() == [
            ("example.com",),
        ]


@pytest.mark.parametrize("with_snapshot", [False, True])
def test_merged_worker_cache_replaces_existing_database(tmp_path: Path, with_snapshot: bool):
    """Verify merged worker cache replaces existing database."""
    target = tmp_path / "merged.sqlite3"
    source = tmp_path / "worker.sqlite3"
    timestamps = {"checked_at": "2026-11-22T00:00:00Z", "expires_at": "2026-11-23T00:00:00Z"}
    _write_delegation_cache_row(target, **timestamps)
    with closing(sqlite3.connect(target)) as connection:
        connection.execute("UPDATE delegation_history SET domain = 'old.example.com'")
        connection.commit()
    _write_delegation_cache_row(source, **timestamps)
    snapshot = snapshot_worker_cache(source)
    assert snapshot is not None

    summary = merge_worker_caches([snapshot if with_snapshot else None], target_path=target)

    assert summary["final_cache_path"] == target.as_posix()
    assert summary["merged_cache_count"] == int(with_snapshot)
    assert summary["missing_cache_count"] == int(not with_snapshot)
    assert not target.with_name(target.name + "-wal").exists()
    assert not target.with_name(target.name + "-shm").exists()
    with closing(sqlite3.connect(target)) as connection:
        assert connection.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert connection.execute("SELECT domain FROM delegation_history").fetchall() == (
            [("example.com",)] if with_snapshot else []
        )


def test_merged_worker_cache_preserves_existing_output_if_write_fails(tmp_path: Path, monkeypatch):
    """Verify merged worker cache preserves existing output if write fails."""
    target = tmp_path / "merged.sqlite3"
    _write_delegation_cache_row(
        target, checked_at="2026-11-22T00:00:00Z", expires_at="2026-11-23T00:00:00Z",
    )
    original = target.read_bytes()
    replace_rows = CacheRepository.replace_cache_table_rows

    def write_then_fail(self, **rows):
        replace_rows(self, **{**rows, "delegation_rows": []})
        raise OSError("fixture output failure")

    monkeypatch.setattr(CacheRepository, "replace_cache_table_rows", write_then_fail)
    with pytest.raises(OSError, match="fixture output failure"):
        merge_worker_caches([], target_path=target)
    assert target.read_bytes() == original


def test_merged_worker_cache_preserves_output_with_live_wal(tmp_path: Path):
    """Verify merged worker cache preserves output with live wal."""
    target = tmp_path / "merged.sqlite3"
    _write_delegation_cache_row(
        target, checked_at="2026-11-22T00:00:00Z", expires_at="2026-11-23T00:00:00Z",
    )
    with closing(sqlite3.connect(target)) as connection:
        with connection:
            connection.execute("UPDATE delegation_history SET domain = 'active.example.com'")
        wal = target.with_name(target.name + "-wal")
        original = target.read_bytes(), wal.read_bytes()

        with pytest.raises(ValueError, match="SQLite journal"):
            merge_worker_caches([], target_path=target)
        assert (target.read_bytes(), wal.read_bytes()) == original


def test_failed_sqlite_backup_leaves_snapshot_unavailable(tmp_path, monkeypatch):
    """Verify failed SQLite backup leaves snapshot unavailable."""
    source = tmp_path / "overlay.sqlite3"
    CacheRepository.load(source).close()

    def failed_connection(*args, **kwargs):
        raise sqlite3.OperationalError("fixture backup failure")

    monkeypatch.setattr(sqlite3, "connect", failed_connection)
    assert snapshot_worker_cache(source) is None


def test_cache_timestamp_parser_requires_timezone_offset() -> None:
    """Cache timestamp parser requires timezone offset."""
    with pytest.raises(ValueError, match="timezone offset"):
        parse_cache_timestamp("2026-11-24T00:00:00")


def test_cache_timestamps_reject_naive_write_values() -> None:
    """Cache timestamps reject naive write values."""
    naive = datetime(2026, 11, 24)
    with pytest.raises(ValueError, match="checked_at must be timezone-aware"):
        CacheTimestamps(checked_at=naive)
    with pytest.raises(ValueError, match="expires_at must be timezone-aware"):
        CacheTimestamps(
            checked_at=datetime(2026, 11, 24, tzinfo=timezone.utc),
            expires_at=naive,
        )


def test_cache_fetch_request_rejects_naive_read_cutoff() -> None:
    """Cache fetch request rejects naive read cutoff."""
    with pytest.raises(ValueError, match="cache read timestamp must be timezone-aware"):
        CacheFetchRequest(
            table_name="timestamp_rows",
            columns="*",
            where_sql="identity = ?",
            values=("item",),
            record_factory=lambda row: None,
            now=datetime(2026, 11, 24),
        )


def test_cache_timestamp_parser_normalizes_aware_offset_to_utc() -> None:
    """Cache timestamp parser normalizes aware offset to UTC."""
    parsed = parse_cache_timestamp("2026-11-24T08:00:00+08:00")
    assert parsed == datetime(2026, 11, 24, tzinfo=timezone.utc)


def test_invalid_cache_timestamp_is_a_miss(tmp_path: Path, caplog) -> None:
    """Verify invalid cache timestamp is a miss."""
    cache = tmp_path / "worker.sqlite3"
    _write_delegation_cache_row(
        cache,
        checked_at="2026-11-24T00:00:00",
        expires_at="2099-01-01T00:00:00Z",
    )
    record = asyncio.run(AsyncCacheService(cache).get_fresh_delegation(
        "example.com", "resolver", datetime(2026, 11, 24, tzinfo=timezone.utc)
    ))

    assert record is None
    assert "invalid timestamp" in caplog.text


def test_invalid_cache_schema_is_a_miss_when_reading(tmp_path: Path, caplog) -> None:
    """Verify invalid cache schema is a miss when reading."""
    cache = tmp_path / "worker.sqlite3"
    _write_delegation_cache_row(
        cache,
        checked_at="2026-11-24T00:00:00Z",
        expires_at="2099-01-01T00:00:00Z",
    )
    _add_unexpected_cache_column(cache)

    record = asyncio.run(AsyncCacheService(cache).get_fresh_delegation(
        "example.com", "resolver", datetime(2026, 11, 24, tzinfo=timezone.utc)
    ))

    assert record is None
    assert "Skipping unreadable cache" in caplog.text


def test_cache_repository_rejects_partial_database_without_filling_tables(
    tmp_path: Path,
) -> None:
    """Cache repository rejects partial database without filling tables."""
    path = tmp_path / "partial.sqlite3"
    connection = sqlite3.connect(path)
    try:
        connection.execute(
            f"CREATE TABLE {DELEGATION_TABLE} (domain TEXT PRIMARY KEY)"
        )
        connection.commit()
    finally:
        connection.close()

    with pytest.raises(sqlite3.DatabaseError, match="current schema"):
        CacheRepository.load(path)

    connection = sqlite3.connect(path)
    try:
        table_names = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_schema WHERE type = 'table' "
                "AND name NOT GLOB 'sqlite_*'"
            )
        }
    finally:
        connection.close()
    assert table_names == {DELEGATION_TABLE}


def test_cache_repository_rejects_preexisting_empty_database_without_mutation(
    tmp_path: Path,
) -> None:
    """Cache repository rejects existing empty database without mutation."""
    path = tmp_path / "empty.sqlite3"
    connection = sqlite3.connect(path)
    connection.close()
    original_bytes = path.read_bytes()

    with pytest.raises(sqlite3.DatabaseError, match="current schema"):
        CacheRepository.load(path)

    assert path.read_bytes() == original_bytes
    connection = sqlite3.connect(path)
    try:
        table_names = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_schema WHERE type = 'table' "
                "AND name NOT GLOB 'sqlite_*'"
            )
        }
    finally:
        connection.close()
    assert table_names == set()


def test_cache_repository_initializes_missing_database_path(tmp_path: Path) -> None:
    """Cache repository initializes missing database path."""
    path = tmp_path / "new-cache.sqlite3"
    assert not path.exists()

    repository = CacheRepository.load(path)
    repository.close()

    connection = sqlite3.connect(path)
    try:
        table_names = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_schema WHERE type = 'table' "
                "AND name NOT GLOB 'sqlite_*'"
            )
        }
    finally:
        connection.close()
    assert table_names == {
        DELEGATION_TABLE,
        HOST_RESOLUTION_TABLE,
        IP_LOCATION_TABLE,
    }


def test_cache_repository_rejects_unexpected_column(tmp_path: Path) -> None:
    """Cache repository rejects unexpected column."""
    path = tmp_path / "extra-column.sqlite3"
    repository = CacheRepository.load(path)
    repository.close()
    _add_unexpected_cache_column(path)

    with pytest.raises(sqlite3.DatabaseError, match="current schema"):
        CacheRepository.load(path)


def test_cache_repository_rejects_missing_identity_key(tmp_path: Path) -> None:
    """Cache repository rejects missing identity key."""
    path = tmp_path / "missing-key.sqlite3"
    repository = CacheRepository.load(path)
    repository.close()
    _remove_delegation_identity_key(path)

    with pytest.raises(sqlite3.DatabaseError, match="current schema"):
        CacheRepository.load(path)


@pytest.mark.parametrize("invalid_source", ["first", "second"])
@pytest.mark.parametrize("invalid_column", ["checked_at", "expires_at"])
def test_aggregate_cache_merge_skips_invalid_timestamp_rows(
    tmp_path: Path, invalid_source: str, invalid_column: str
) -> None:
    """Aggregate cache merge skips invalid timestamp rows."""
    target = tmp_path / "target.sqlite3"
    first = tmp_path / "first.sqlite3"
    second = tmp_path / "second.sqlite3"
    valid_timestamps = {
        "checked_at": "2025-01-01T00:00:00Z",
        "expires_at": "2099-01-01T00:00:00Z",
    }
    invalid_timestamps = {
        **valid_timestamps,
        invalid_column: "9999-01-01T00:00:00",
    }
    _write_delegation_cache_row(
        first,
        **(invalid_timestamps if invalid_source == "first" else valid_timestamps),
    )
    _write_delegation_cache_row(
        second,
        **(invalid_timestamps if invalid_source == "second" else valid_timestamps),
    )

    CacheMerger().merge(source_paths=[first, second], target_path=target)

    connection = sqlite3.connect(target)
    try:
        row = connection.execute(
            f"SELECT checked_at, expires_at FROM {DELEGATION_TABLE} "
            "WHERE domain = ? AND resolver_key = ?",
            ("example.com", "resolver"),
        ).fetchone()
    finally:
        connection.close()
    assert row == (
        valid_timestamps["checked_at"],
        valid_timestamps["expires_at"],
    )


def test_aggregate_cache_merge_skips_invalid_schema_before_reading_any_rows(
    tmp_path: Path,
) -> None:
    """Aggregate cache merge skips invalid schema before reading any rows."""
    target = tmp_path / "target.sqlite3"
    candidate = tmp_path / "candidate.sqlite3"
    target_cache = CacheRepository.load(target)
    target_cache.close()
    _write_delegation_cache_row(
        candidate,
        checked_at="2025-01-01T00:00:00Z",
        expires_at="2099-01-01T00:00:00Z",
    )
    _add_unexpected_cache_column(candidate)

    result = CacheMerger().merge(
        source_paths=[candidate], target_path=target
    )

    assert result["invalid_cache_count"] == 1
    connection = sqlite3.connect(target)
    try:
        row = connection.execute(
            f"SELECT domain FROM {DELEGATION_TABLE}"
        ).fetchone()
    finally:
        connection.close()
    assert row is None


def test_aggregate_cache_merge_discards_candidate_after_late_read_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Aggregate cache merge discards candidate after late read error."""
    candidate = tmp_path / "candidate.sqlite3"
    _write_delegation_cache_row(
        candidate,
        checked_at="2025-01-01T00:00:00Z",
        expires_at="2099-01-01T00:00:00Z",
    )
    rows = CacheMergeRows()
    counts = CacheMergeCounts(candidate_cache_count=1)
    merger = CacheMerger()
    merge_cache_table = merger.merge_cache_table
    table_reads = 0

    def fail_on_second_table_read(
        *,
        rows_by_key: dict[tuple[str, ...], sqlite3.Row],
        connection: sqlite3.Connection,
        source_path: Path,
        table_name: str,
        key_columns: tuple[str, ...],
    ) -> int:
        nonlocal table_reads
        table_reads += 1
        if table_reads == 2:
            raise sqlite3.DatabaseError("simulated unreadable cache table")
        return merge_cache_table(
            rows_by_key=rows_by_key,
            connection=connection,
            source_path=source_path,
            table_name=table_name,
            key_columns=key_columns,
        )

    monkeypatch.setattr(merger, "merge_cache_table", fail_on_second_table_read)
    merger.merge_candidate_cache(rows=rows, counts=counts, cache_path=candidate)

    assert counts.invalid_cache_count == 1
    assert counts.merged_cache_count == 0
    assert isinstance(rows.delegation, dict) and not rows.delegation


def test_canonical_cache_schema_is_checked_in_one_query(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify canonical cache schema is checked in one query."""
    cache_path = tmp_path / "cache.sqlite"
    _write_delegation_cache_row(
        cache_path, checked_at="2025-01-01T00:00:00Z", expires_at="2025-03-01T00:00:00Z",
    )
    trace: list[str] = []
    original_connect = sqlite3.connect

    def traced_connect(*args, **kwargs):
        connection = original_connect(*args, **kwargs)
        connection.set_trace_callback(trace.append)
        return connection

    monkeypatch.setattr(sqlite3, "connect", traced_connect)
    CacheRepository.load(cache_path).close()
    open_queries = [
        sql for sql in trace if "from sqlite_schema" in sql.lower() or "table_xinfo" in sql.lower()
    ]
    trace.clear()
    cache = AsyncCacheService(cache_path)
    record = asyncio.run(cache.get_fresh_delegation(
        "example.com", "resolver", datetime(2025, 2, 1, tzinfo=timezone.utc),
    ))
    assert record is not None
    read_queries = [
        sql for sql in trace if "from sqlite_schema" in sql.lower() or "table_xinfo" in sql.lower()
    ]
    assert len(open_queries) == 1, open_queries
    assert len(read_queries) == 1, read_queries


def test_noncanonical_create_sql_with_valid_columns_is_accepted(tmp_path: Path) -> None:
    """Verify noncanonical create sql with valid columns is accepted."""
    generated_path = tmp_path / "generated.sqlite"
    CacheRepository.load(generated_path).close()
    with sqlite3.connect(generated_path) as generated:
        definitions = generated.execute(
            "SELECT name, sql FROM sqlite_schema WHERE type = 'table'"
        ).fetchall()
    generated.close()

    legacy_path = tmp_path / "legacy.sqlite"
    with sqlite3.connect(legacy_path) as legacy:
        for name, sql in definitions:
            legacy.execute(sql.replace(f"CREATE TABLE {name}", f'CREATE TABLE "{name}"', 1))
        stored = legacy.execute("SELECT name, sql FROM sqlite_schema WHERE type = 'table'")
        assert dict(stored) != dict(definitions)
    legacy.close()
    _write_delegation_cache_row(
        legacy_path, checked_at="2025-01-01T00:00:00Z", expires_at="2025-03-01T00:00:00Z",
    )
    record = asyncio.run(AsyncCacheService(legacy_path).get_fresh_delegation(
        "example.com", "resolver", datetime(2025, 2, 1, tzinfo=timezone.utc),
    ))
    assert record is not None
