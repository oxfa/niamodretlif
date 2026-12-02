"""Async cache facade and per-table writer tasks."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import sqlite3
from collections.abc import Callable
from contextvars import copy_context
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from threading import Lock
from typing import Any, Generic, TypeVar

from workflow_pipeline.worker.cache.constants import (
    DELEGATION_WRITER_QUEUE_SIZE,
    IP_LOCATION_WRITER_QUEUE_SIZE,
    HOST_RESOLUTION_WRITER_QUEUE_SIZE,
)
from workflow_pipeline.worker.cache.requests import (
    DelegationCacheWriteRequest,
    IpLocationCacheWriteRequest,
    HostResolutionCacheWriteRequest,
)
from workflow_pipeline.worker.cache.repository import (
    DELEGATION_TABLE,
    IP_LOCATION_TABLE,
    HOST_RESOLUTION_TABLE,
    DelegationHistoryRecord,
    IpLocationHistoryRecord,
    HostResolutionHistoryRecord,
    CacheRepository,
    validate_cache_schema,
)

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class CacheFetchRequest:
    """Read-through cache lookup request for one physical cache table."""

    table_name: str
    columns: str
    where_sql: str
    values: tuple[str, ...]
    record_factory: Callable[[sqlite3.Row], Any]
    now: datetime

    def __post_init__(self) -> None:
        if not isinstance(self.now, datetime):
            raise TypeError("cache read timestamp must be a datetime")
        if self.now.tzinfo is None or self.now.utcoffset() is None:
            raise ValueError("cache read timestamp must be timezone-aware")


def _open_read_connection(path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    return connection


class AsyncCacheService:
    """Read fresh entries from the Worker's SQLite cache."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def _fetch_one(self, request: CacheFetchRequest) -> Any | None:
        if not self.path.is_file():
            return None
        try:
            with contextlib.closing(_open_read_connection(self.path)) as connection:
                # Keep schema validation and the lookup on one read snapshot.
                connection.execute("BEGIN")
                validate_cache_schema(connection)
                rows = connection.execute(
                    (
                        f"SELECT {request.columns} FROM {request.table_name} "
                        f"WHERE {request.where_sql}"
                    ),
                    request.values,
                )
                for row in rows:
                    try:
                        record = request.record_factory(row)
                    except ValueError as exc:
                        logger.warning(
                            "Skipping cache row with invalid timestamp at %s: %s",
                            self.path,
                            exc,
                        )
                        continue
                    if not record.is_expired(request.now):
                        return record
        except sqlite3.DatabaseError as exc:
            logger.warning("Skipping unreadable cache at %s: %s", self.path, exc)
        return None

    async def get_fresh_delegation(
        self, domain: str, resolver_key: str, now: datetime
    ) -> DelegationHistoryRecord | None:
        """Return a fresh delegation record."""
        return await asyncio.to_thread(
            self._fetch_one,
            CacheFetchRequest(
                table_name=DELEGATION_TABLE,
                columns="*",
                where_sql="domain = ? AND resolver_key = ?",
                values=(domain, resolver_key),
                record_factory=DelegationHistoryRecord.from_row,
                now=now,
            )
        )

    async def get_fresh_host_resolution(
        self, host: str, resolver_key: str, now: datetime
    ) -> HostResolutionHistoryRecord | None:
        """Return a fresh host-resolution record."""
        return await asyncio.to_thread(
            self._fetch_one,
            CacheFetchRequest(
                table_name=HOST_RESOLUTION_TABLE,
                columns="*",
                where_sql="host = ? AND resolver_key = ?",
                values=(host, resolver_key),
                record_factory=HostResolutionHistoryRecord.from_row,
                now=now,
            )
        )

    async def get_fresh_ip_location(
        self, provider: str, ip: str, now: datetime
    ) -> IpLocationHistoryRecord | None:
        """Return a fresh IP-location record."""
        return await asyncio.to_thread(
            self._fetch_one,
            CacheFetchRequest(
                table_name=IP_LOCATION_TABLE,
                columns="*",
                where_sql="provider = ? AND ip = ?",
                values=(provider, ip),
                record_factory=IpLocationHistoryRecord.from_row,
                now=now,
            )
        )


WriteRequestT = TypeVar("WriteRequestT")


class CacheWriteDispatcher(Generic[WriteRequestT]):
    """Own one async cache write queue and its shutdown sentinel."""

    def __init__(
        self,
        path: Path,
        handler: Callable[[CacheRepository, WriteRequestT], None],
        *,
        maxsize: int = 0,
    ) -> None:
        self.path = path
        self.handler = handler
        self.queue: asyncio.Queue[WriteRequestT | None] = asyncio.Queue(maxsize=maxsize)

    async def enqueue(self, request: WriteRequestT | None) -> None:
        """Queue one cache write request or shutdown sentinel."""
        await self.queue.put(request)

    async def join(self) -> None:
        """Wait until all queued cache requests are processed."""
        await self.queue.join()

    async def run(self) -> None:
        """Drain cache write requests until a sentinel is received."""
        cache = CacheRepository.load(self.path)
        try:
            while True:
                request = await self.queue.get()
                try:
                    if request is None:
                        return
                    await self._write_request(cache, request)
                finally:
                    self.queue.task_done()
        finally:
            cache.close()

    async def _write_request(self, cache: CacheRepository, request: WriteRequestT) -> None:
        context = copy_context()
        start_lock = Lock()
        claimed = False

        def claim_write() -> bool:
            nonlocal claimed
            with start_lock:
                if claimed:
                    return False
                claimed = True
                return True

        def write_in_context() -> None:
            if claim_write():
                context.run(self.handler, cache, request)

        write = asyncio.get_running_loop().run_in_executor(None, write_in_context)
        try:
            await asyncio.shield(write)
        except asyncio.CancelledError:
            if claim_write():
                write.cancel()
                raise
            # The thread can still use the connection after the dispatcher is cancelled.
            while not write.done():
                try:
                    await asyncio.wait((write,))
                except asyncio.CancelledError:
                    continue
            if not write.cancelled():
                write.exception()
            raise


def _write_delegation(
    cache: CacheRepository, request: DelegationCacheWriteRequest
) -> None:
    cache.put_delegation(request)


def _write_host_resolution(
    cache: CacheRepository, request: HostResolutionCacheWriteRequest
) -> None:
    cache.put_host_resolution(request)


def _write_ip_location(
    cache: CacheRepository, request: IpLocationCacheWriteRequest
) -> None:
    cache.put_ip_location(request)


def build_delegation_cache_writer(
    path: Path, *, maxsize: int = 0
) -> CacheWriteDispatcher[DelegationCacheWriteRequest]:
    """Build the async writer responsible for delegation cache rows."""
    return CacheWriteDispatcher(path, _write_delegation, maxsize=maxsize)


def build_host_resolution_cache_writer(
    path: Path, *, maxsize: int = 0
) -> CacheWriteDispatcher[HostResolutionCacheWriteRequest]:
    """Build the async writer responsible for host-resolution cache rows."""
    return CacheWriteDispatcher(path, _write_host_resolution, maxsize=maxsize)


def build_ip_location_cache_writer(
    path: Path, *, maxsize: int = 0
) -> CacheWriteDispatcher[IpLocationCacheWriteRequest]:
    """Build the async writer responsible for IP-location cache rows."""
    return CacheWriteDispatcher(path, _write_ip_location, maxsize=maxsize)


@dataclass
class WorkerCacheBundle:
    """Own the cache reader and the three named Worker stage writers."""

    reader: AsyncCacheService
    delegation_writer: CacheWriteDispatcher[DelegationCacheWriteRequest]
    host_resolution_writer: CacheWriteDispatcher[HostResolutionCacheWriteRequest]
    ip_location_writer: CacheWriteDispatcher[IpLocationCacheWriteRequest]

    @classmethod
    def for_path(cls, cache_path: Path) -> WorkerCacheBundle:
        """Construct the reader and bounded writer queues for a Worker cache."""
        return cls(
            reader=AsyncCacheService(cache_path),
            delegation_writer=build_delegation_cache_writer(
                cache_path, maxsize=DELEGATION_WRITER_QUEUE_SIZE
            ),
            host_resolution_writer=build_host_resolution_cache_writer(
                cache_path, maxsize=HOST_RESOLUTION_WRITER_QUEUE_SIZE
            ),
            ip_location_writer=build_ip_location_cache_writer(
                cache_path, maxsize=IP_LOCATION_WRITER_QUEUE_SIZE
            ),
        )

    @property
    def writers(self) -> tuple[CacheWriteDispatcher[Any], ...]:
        """Return the stage writers for startup and shutdown."""
        return self.delegation_writer, self.host_resolution_writer, self.ip_location_writer

    def require_cache_path(self, configured: Path) -> None:
        """Require the reader and named writers to use the configured database."""
        expected = configured.resolve()
        for component in (self.reader, *self.writers):
            if component.path.resolve() != expected:
                raise ValueError(
                    f"cache bundle must use the configured cache path {configured}; "
                    f"got {component.path}"
                )
