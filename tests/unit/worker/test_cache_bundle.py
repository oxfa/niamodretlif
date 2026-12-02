"""Worker cache dispatcher configuration and execution."""

import asyncio
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from threading import Event
from unittest.mock import AsyncMock

import pytest

from tests.support.runtime_stage_support import (
    actionable_delegation,
    validated_worker_assignment,
)
from workflow_pipeline.worker.cache.constants import (
    DELEGATION_WRITER_QUEUE_SIZE,
    HOST_RESOLUTION_WRITER_QUEUE_SIZE,
    IP_LOCATION_WRITER_QUEUE_SIZE,
)
from workflow_pipeline.worker.cache.repository import DELEGATION_TABLE, CacheRepository
from workflow_pipeline.worker.cache.requests import (
    CacheIdentity,
    CacheTimestamps,
    DelegationCacheWriteRequest,
)
from workflow_pipeline.worker.cache.service import CacheWriteDispatcher, WorkerCacheBundle
from workflow_pipeline.worker.config import WorkerRuntimeConfig
from workflow_pipeline.worker.dns_query import lookup as dns_lookup
from workflow_pipeline.worker.dns_query.query_coordinator import DNSEndpoint
from workflow_pipeline.worker.runtime import lookup_services
from workflow_pipeline.worker.runtime.executor import PipelineExecutor


def test_cache_writers_keep_their_stage_queue_limits(tmp_path: Path) -> None:
    """Verify cache writers keep their stage queue limits."""
    bundle = WorkerCacheBundle.for_path(tmp_path / "cache.sqlite")

    assert bundle.delegation_writer.queue.maxsize == DELEGATION_WRITER_QUEUE_SIZE
    assert bundle.host_resolution_writer.queue.maxsize == HOST_RESOLUTION_WRITER_QUEUE_SIZE
    assert bundle.ip_location_writer.queue.maxsize == IP_LOCATION_WRITER_QUEUE_SIZE
    assert bundle.writers == (
        bundle.delegation_writer, bundle.host_resolution_writer, bundle.ip_location_writer,
    )


def test_executor_rejects_a_bundle_for_another_cache(tmp_path: Path) -> None:
    """Reject conflicting cache paths before initializing either database."""
    configured = tmp_path / "configured.sqlite"
    alternate = tmp_path / "alternate.sqlite"
    config = {
        "config_name": "fixture",
        "cache": {"cache_file": str(configured)},
        "runtime": WorkerRuntimeConfig().model_dump(mode="json"),
    }
    with pytest.raises(ValueError, match="cache bundle must use the configured cache path"):
        PipelineExecutor(
            config,
            prepared_metadata=validated_worker_assignment({}),
            cache_bundle=WorkerCacheBundle.for_path(alternate),
        )

    assert not configured.exists()
    assert not alternate.exists()


def test_executor_rejects_a_replacement_writer_for_another_cache(tmp_path: Path) -> None:
    """Recheck cache paths before starting a replacement dispatcher."""
    configured = tmp_path / "configured.sqlite"
    alternate = tmp_path / "alternate.sqlite"
    config = {
        "config_name": "fixture",
        "cache": {"cache_file": str(configured)},
        "runtime": WorkerRuntimeConfig().model_dump(mode="json"),
    }
    bundle = WorkerCacheBundle.for_path(configured)
    executor = PipelineExecutor(
        config, prepared_metadata=validated_worker_assignment({}), cache_bundle=bundle
    )
    bundle.delegation_writer = WorkerCacheBundle.for_path(alternate).delegation_writer
    try:
        with pytest.raises(ValueError, match="cache bundle must use the configured cache path"):
            executor.run()
    finally:
        executor.close()

    assert not alternate.exists()


def test_executor_runs_replacement_delegation_writer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify executor runs replacement delegation writer."""
    def endpoint(*, nameserver, weight, **_):
        return DNSEndpoint("system_resolver", nameserver, object(), weight)

    monkeypatch.setattr(dns_lookup, "build_dns_endpoint", endpoint)
    monkeypatch.setattr(
        lookup_services, "lookup_delegation_async",
        AsyncMock(return_value=actionable_delegation()),
    )
    cache = tmp_path / "cache.sqlite"
    runtime = WorkerRuntimeConfig().model_dump(mode="json")
    runtime["stage_concurrency"]["adaptive"]["enabled"] = False
    bundle = WorkerCacheBundle.for_path(cache)
    executor = PipelineExecutor(
        {"config_name": "fixture", "cache": {"cache_file": str(cache)}, "runtime": runtime},
        cache_bundle=bundle,
        prepared_metadata=validated_worker_assignment({"example.com": {"example.com"}}),
    )
    written_domains: list[str] = []

    def record_write(_cache: CacheRepository, request: DelegationCacheWriteRequest) -> None:
        written_domains.append(request.identity.name)

    try:
        monkeypatch.setattr(
            bundle,
            "delegation_writer",
            CacheWriteDispatcher(cache, record_write),
        )
        result = asyncio.run(asyncio.wait_for(executor.run_async(), timeout=10))
    finally:
        executor.close()

    assert written_domains == ["example.com"]
    assert [row.registrable_domain for row in result.registrable_domain_results] == ["example.com"]
    assert [row.input_domain for row in result.input_domain_results] == ["example.com"]
    with closing(sqlite3.connect(cache)) as connection:
        assert connection.execute(f"SELECT count(*) FROM {DELEGATION_TABLE}").fetchone() == (0,)


@pytest.mark.parametrize(
    "domains",
    [
        pytest.param(("example.com", "example.net"), id="queued-write"),
        pytest.param(("example.com", "example.net", "example.org"), id="full-queue"),
    ],
)
def test_executor_surfaces_failed_cache_writer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, domains: tuple[str, ...],
) -> None:
    """Propagate the writer error with writes queued or waiting to be enqueued."""
    cache = tmp_path / "cache.sqlite"
    bundle = WorkerCacheBundle.for_path(cache)
    pending_write = Event()
    attempted: list[str] = []
    failure = sqlite3.OperationalError("fixture cache write failed")

    def fail_write(_cache: CacheRepository, _request: DelegationCacheWriteRequest) -> None:
        assert pending_write.wait(timeout=5)
        raise failure

    bundle.delegation_writer = CacheWriteDispatcher(cache, fail_write, maxsize=1)
    enqueue = bundle.delegation_writer.enqueue

    async def track_enqueue(request: DelegationCacheWriteRequest | None) -> None:
        if request is not None:
            attempted.append(request.identity.name)
            if len(attempted) == len(domains):
                pending_write.set()
        await enqueue(request)

    async def lookup(_checker, domain: str, **_kwargs):
        return replace(actionable_delegation(), domain=domain)

    monkeypatch.setattr(bundle.delegation_writer, "enqueue", track_enqueue)
    monkeypatch.setattr(lookup_services, "lookup_delegation_async", lookup)
    runtime = WorkerRuntimeConfig().model_dump(mode="json")
    runtime["stage_concurrency"]["adaptive"]["enabled"] = False
    executor = PipelineExecutor(
        {"config_name": "fixture", "cache": {"cache_file": str(cache)}, "runtime": runtime},
        prepared_metadata=validated_worker_assignment({domain: {domain} for domain in domains}),
        cache_bundle=bundle,
    )
    try:
        with pytest.raises(sqlite3.OperationalError, match="fixture cache write failed") as exc:
            asyncio.run(asyncio.wait_for(executor.run_async(), timeout=2))
    finally:
        pending_write.set()
        executor.close()

    assert exc.value is failure
    assert set(attempted) == set(domains)


def _delegation_write_request() -> DelegationCacheWriteRequest:
    delegation = actionable_delegation()
    return DelegationCacheWriteRequest(
        identity=CacheIdentity(delegation.domain, "fixture"),
        dns=delegation.dns,
        soa=delegation.soa,
        no_nameservers=delegation.no_nameservers,
        nameservers=delegation.nameservers,
        timestamps=CacheTimestamps(datetime.now(timezone.utc)),
    )


def test_cache_writer_finishes_active_write_when_cancelled(tmp_path: Path) -> None:
    """Keep the SQLite connection open through repeated cancellation."""
    path = tmp_path / "cache.sqlite"

    async def cancel_during_write() -> None:
        started = asyncio.Event()
        release = Event()
        loop = asyncio.get_running_loop()

        def write(cache: CacheRepository, request: DelegationCacheWriteRequest) -> None:
            loop.call_soon_threadsafe(started.set)
            assert release.wait(timeout=5)
            cache.put_delegation(request)

        writer = CacheWriteDispatcher(path, write)
        await writer.enqueue(_delegation_write_request())
        task = asyncio.create_task(writer.run())
        try:
            await asyncio.wait_for(started.wait(), timeout=3)
            for _ in range(2):
                task.cancel()
                await asyncio.sleep(0)
                assert not task.done()
        finally:
            release.set()
            (outcome,) = await asyncio.gather(task, return_exceptions=True)
        assert isinstance(outcome, asyncio.CancelledError)

    asyncio.run(cancel_during_write())
    with closing(sqlite3.connect(path)) as connection:
        assert connection.execute(f"SELECT domain FROM {DELEGATION_TABLE}").fetchall() == [
            ("example.com",),
        ]


def test_cache_writer_cancels_write_waiting_for_thread(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Finish cancellation before the pool can run the queued write."""
    path = tmp_path / "cache.sqlite"

    async def cancel_queued_write() -> None:
        loop = asyncio.get_running_loop()
        release = Event()
        pool = ThreadPoolExecutor(max_workers=1)
        loop.set_default_executor(pool)
        blocker = loop.run_in_executor(None, release.wait, 10)
        submitted = asyncio.Event()
        submit = pool.submit

        def record_submission(fn, /, *args, **kwargs):
            future = submit(fn, *args, **kwargs)
            submitted.set()
            return future

        monkeypatch.setattr(pool, "submit", record_submission)
        writer = CacheWriteDispatcher(path, CacheRepository.put_delegation)
        await writer.enqueue(_delegation_write_request())
        task = asyncio.create_task(writer.run())
        try:
            await asyncio.wait_for(submitted.wait(), timeout=3)
            task.cancel()
            done, _ = await asyncio.wait((task,), timeout=1)
            assert task in done
            assert task.cancelled()
        finally:
            release.set()
            await blocker
            await asyncio.gather(task, return_exceptions=True)

    asyncio.run(cancel_queued_write())
    with closing(sqlite3.connect(path)) as connection:
        assert connection.execute(f"SELECT domain FROM {DELEGATION_TABLE}").fetchall() == []
