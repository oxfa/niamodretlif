"""Worker cache dispatcher configuration and execution."""

import asyncio
import sqlite3
from contextlib import closing
from pathlib import Path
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
from workflow_pipeline.worker.cache.requests import DelegationCacheWriteRequest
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
