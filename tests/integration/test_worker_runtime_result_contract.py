"""Focused coverage for source-blind worker assignment and result collections."""

from __future__ import annotations

import asyncio
import json
import sqlite3
from abc import ABC, abstractmethod
from collections.abc import Mapping, Sequence
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, TypeGuard

import pytest
from pydantic import ValidationError

from tests.support.handoff_test_support import (
    prepare_worker_handoff_path,
    run_fixture_worker,
    worker_aggregate_handoff_path,
    worker_cache_path,
)
from tests.support.public_suffix_test_support import fixture_public_suffix_snapshot
from tests.support.runtime_stage_support import (
    collect_filtered_worker_result,
    lookup_actionable_delegation,
    runtime_stage_settings,
    validated_worker_assignment,
)
from tests.support.worker_result_support import actionable_root_row, filtered_input_row
from workflow_pipeline.pipeline_run.commands import main
from workflow_pipeline.worker.assignment_manifest import (
    PreparedRuntimeMetadata,
    WorkerRuntimeStageConcurrencyAdaptiveSpec,
    load_prepare_worker_assignment,
)
from workflow_pipeline.worker.cache.repository import (
    CacheRepository,
    merge_worker_caches,
    parse_cache_timestamp,
)
from workflow_pipeline.worker.cache.requests import (
    CacheIdentity,
    CacheTimestamps,
    DelegationCacheWriteRequest,
)
from workflow_pipeline.worker.config import (
    DelegationTTLConfig,
    DNSECSConfig,
    DNSQueryRateLimitConfig,
    HostResolutionTTLConfig,
)
from workflow_pipeline.worker.delegation.lookup import (
    DelegationChecker,
    DelegationDnsEvidence,
    DelegationResult,
    DelegationSoaEvidence,
)
from workflow_pipeline.worker.host_resolution.lookup import (
    HostResolutionAddressEvidence,
    HostResolutionChecker,
    HostResolutionDnsEvidence,
    HostResolutionResult,
)
from workflow_pipeline.worker.ip_location.providers import (
    IPLocationProvider,
    IPLocationResult,
)
from workflow_pipeline.worker.runtime import executor, lookup_services
from workflow_pipeline.worker.runtime.capacity import (
    DNSStageCapacityGroup,
    RuntimeDNSCapacityGroups,
    discover_dns_capacity_groups,
)
from workflow_pipeline.worker.runtime.constants import DELEGATION_TO_HOST_RESOLUTION_QUEUE_SIZE
from workflow_pipeline.worker.runtime.contracts import HostResolutionWorkItem, ParsedInputDomain
from workflow_pipeline.worker.runtime.loading import RuntimeItemLoader
from workflow_pipeline.worker.runtime.queues import RuntimeQueueSet
from workflow_pipeline.worker.runtime.result_collector import (
    WorkerResultCollector,
    validate_assignment_coverage,
)
from workflow_pipeline.worker.worker_to_aggregate_manifest import (
    WorkerDomainResultsEnvelope,
    load_worker_aggregate_manifest,
)

WORKER_ID = "worker-1"
CONFIG_NAME = "fixture"


def _delegation_profile() -> dict[str, Any]:
    return {
        "dns_query": {
            "default_resolvers": [{"resolver": "system_resolver", "weight": None}],
            "timeout": 5.0,
            "retry_backoff_base_seconds": 1.0,
            "query_rate_limit": DNSQueryRateLimitConfig().model_dump(mode="json"),
        },
        "delegation": {
            "resolvers": None,
            "timeout": None,
            "query_rate_limit": None,
            "retry_attempts": 3,
            "cache_ttl_days": DelegationTTLConfig(actionable=5, unactionable=0).model_dump(
                mode="json"
            ),
        },
    }


def _host_resolution_profile(
    *, resolver: str, resolve_www: bool, weight: int | None = None, cache_ttl_days: int = 7,
) -> dict[str, Any]:
    return {
        "resolvers": [{"resolver": resolver, "weight": weight}],
        "timeout": 5.0,
        "retry_backoff_base_seconds": 1.0,
        "query_rate_limit": DNSQueryRateLimitConfig().model_dump(mode="json"),
        "retry_attempts": 3,
        "ecs": DNSECSConfig().model_dump(mode="json"),
        "resolve_www_for_registrable_domain": resolve_www,
        "cache_ttl_days": HostResolutionTTLConfig(resolved=cache_ttl_days).model_dump(mode="json"),
    }


def _manual_routing(
    *, added: bool = False, selected: bool = False
) -> dict[str, Any]:
    return {
        "manual_routing": {
            "manually_selected_for_filtered": selected,
            "manually_added": added,
        }
    }


def _profiled_worker_metadata() -> dict[str, Any]:
    host_and_ip = {
        **_manual_routing(),
        "host_resolution_profile_id": 0,
        "ip_location_profile_id": 0,
    }
    return {
        "profiles": {
            "delegation": [_delegation_profile()],
            "host_resolution": [
                _host_resolution_profile(resolver="8.8.8.8", resolve_www=True, weight=2),
                _host_resolution_profile(
                    resolver="system_resolver", resolve_www=False, cache_ttl_days=0
                ),
            ],
            "ip_location": [
                {
                    "timeout": 5.0,
                    "cache_ttl_days": 7,
                    "policy": {
                        "enabled": True,
                        "match_scope": "any_ip",
                        "include": {"countries": ["CN"], "regions": []},
                        "exclude": {"countries": [], "regions": []},
                    },
                    "requires_region_lookup": False,
                    "effective_provider": "ipinfo_lite",
                }
            ],
        },
        "delegation_roots": {
            "example.net": {
                "delegation_profile_id": 0,
                "input_domains": {"manual.example.net": _manual_routing(added=True)},
            },
            "example.com": {
                "delegation_profile_id": 0,
                "input_domains": {
                    "example.com": host_and_ip,
                    "selected.example.com": _manual_routing(selected=True),
                    "hostonly.example.com": {
                        **_manual_routing(),
                        "host_resolution_profile_id": 1,
                    },
                    "added.example.com": _manual_routing(added=True),
                    "disabled.example.com": _manual_routing(),
                    "ads.example.com": host_and_ip,
                },
            },
        },
    }


def _write_worker_handoff(state_root: Path, metadata: dict[str, Any]) -> Path:
    identity = {"worker_id": WORKER_ID}
    config_path = prepare_worker_handoff_path(state_root=state_root, **identity)
    config_path.parent.mkdir(parents=True)
    config_path.write_text(
        json.dumps(
            {
                **identity,
                "config_name": CONFIG_NAME,
                "public_suffix_snapshot": fixture_public_suffix_snapshot(),
                "runtime_spec": {
                    "runtime": runtime_stage_settings(
                        WorkerRuntimeStageConcurrencyAdaptiveSpec(enabled=False).model_dump(
                            mode="json"
                        )
                    ),
                },
                "prepared_metadata": metadata,
            }
        ) + "\n",
        encoding="utf-8",
    )
    return worker_aggregate_handoff_path(state_root=state_root, **identity)


def _full_host_queue_assignment(extra_inputs: int) -> PreparedRuntimeMetadata:
    return PreparedRuntimeMetadata.model_validate({
        "profiles": {
            "delegation": [_delegation_profile()],
            "host_resolution": [
                _host_resolution_profile(
                    resolver="system_resolver", resolve_www=False, cache_ttl_days=0,
                ),
            ],
            "ip_location": [],
        },
        "delegation_roots": {"example.com": {
            "delegation_profile_id": 0,
            "input_domains": {
                f"host-{slot:04}.example.com": {
                    **_manual_routing(), "host_resolution_profile_id": 0,
                }
                for slot in range(DELEGATION_TO_HOST_RESOLUTION_QUEUE_SIZE + 1 + extra_inputs)
            },
        }},
    })


@pytest.mark.parametrize(
    ("extra_inputs", "fails"),
    [
        pytest.param(0, True, id="lookup-error"),
        pytest.param(1, True, id="blocked-producer-error"),
        pytest.param(0, False, id="successful-drain"),
    ],
)
def test_worker_drains_full_static_host_queue(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, extra_inputs: int, fails: bool,
) -> None:
    """Report a host lookup failure promptly or finish all queued lookups."""
    assignment = _full_host_queue_assignment(extra_inputs)
    failure = RuntimeError("fixture host lookup failed")

    async def run_worker() -> WorkerDomainResultsEnvelope:
        queues = RuntimeQueueSet.create()
        host_queue = queues.delegation_to_host_resolution
        original_put = host_queue.put
        queue_full = asyncio.Event()

        async def observe_enqueue(item: HostResolutionWorkItem | None) -> None:
            await original_put(item)
            if item is not None and host_queue.full():
                queue_full.set()

        async def resolve(_checker: HostResolutionChecker, host: str, **_: Any):
            await queue_full.wait()
            if fails:
                raise failure
            return HostResolutionResult(
                host=host,
                dns=HostResolutionDnsEvidence(a_exists=True),
                addresses=HostResolutionAddressEvidence(ipv4_addresses=["192.0.2.1"]),
            )

        monkeypatch.setattr(RuntimeQueueSet, "create", lambda: queues)
        monkeypatch.setattr(host_queue, "put", observe_enqueue)
        monkeypatch.setattr(
            lookup_services, "lookup_delegation_async", lookup_actionable_delegation,
        )
        monkeypatch.setattr(lookup_services, "lookup_host_resolution_async", resolve)
        worker = executor.PipelineExecutor(
            {
                "config_name": CONFIG_NAME,
                "cache": {"cache_file": str(tmp_path / "cache.sqlite")},
                "runtime": runtime_stage_settings(
                    WorkerRuntimeStageConcurrencyAdaptiveSpec(enabled=False).model_dump(mode="json")
                ),
            },
            prepared_metadata=assignment,
        )
        try:
            return await asyncio.wait_for(worker.run_async(), timeout=2 if fails else 10)
        finally:
            worker.close()

    if fails:
        with pytest.raises(RuntimeError, match="fixture host lookup failed") as error:
            asyncio.run(run_worker())
        assert error.value is failure
    else:
        result = asyncio.run(run_worker())
        assert {row.input_domain for row in result.input_domain_results} == (
            assignment.validated_input_domains_by_root()["example.com"]
        )


def _envelope(input_domain: str = "example.com") -> dict[str, list[dict[str, object]]]:
    return {
        "registrable_domain_results": [actionable_root_row()],
        "input_domain_results": [filtered_input_row(input_domain)],
    }


@pytest.mark.parametrize(
    ("root_resolver", "www_resolver", "ecs_subnet"),
    [("8.8.8.8", "8.8.8.8", ""), ("1.1.1.1", "9.9.9.9", "192.0.2.0/24")],
    ids=["same-resolver", "same-ecs-fallback"],
)
def test_worker_manifest_rejects_conflicting_ttls_for_shared_www_lookup(
    tmp_path: Path, root_resolver: str, www_resolver: str, ecs_subnet: str,
) -> None:
    """Reject conflicting profiles before Worker execution reads the cache."""
    metadata = _profiled_worker_metadata()
    profiles = metadata["profiles"]["host_resolution"]
    profiles[0] = _host_resolution_profile(resolver=root_resolver, resolve_www=True)
    profiles.append(
        _host_resolution_profile(resolver=www_resolver, resolve_www=False, cache_ttl_days=2)
    )
    for profile in (profiles[0], profiles[2]):
        profile["ecs"] = DNSECSConfig(enabled=bool(ecs_subnet), subnet=ecs_subnet).model_dump()
    inputs = metadata["delegation_roots"]["example.com"]["input_domains"]
    inputs["www.example.com"] = {**_manual_routing(), "host_resolution_profile_id": 2}
    _write_worker_handoff(tmp_path, metadata)
    path = prepare_worker_handoff_path(
        state_root=tmp_path, worker_id=WORKER_ID
    )

    with pytest.raises(ValueError, match="different host-resolution cache TTLs"):
        load_prepare_worker_assignment(path)


def test_runtime_loader_shares_profile_bodies_across_source_blind_work() -> None:
    """Runtime loader shares profile bodies across source-blind work."""
    payload = _profiled_worker_metadata()
    metadata = PreparedRuntimeMetadata.model_validate(payload)
    loader = RuntimeItemLoader(prepared_metadata=metadata)

    work_items = loader.delegation_work_items()
    assert len(work_items) == 2
    first = work_items[0]
    second = work_items[1]
    assert (first.registrable_domain, second.registrable_domain) == (
        "example.com",
        "example.net",
    )
    items = loader.all_input_domains()
    assert [item.entry.host for item in items] == [
        "added.example.com",
        "ads.example.com",
        "disabled.example.com",
        "example.com",
        "hostonly.example.com",
        "selected.example.com",
        "manual.example.net",
    ]
    assert [(item.position.sequence, item.position.total) for item in items] == [
        (index, 7) for index in range(7)
    ]
    assert {
        work.registrable_domain: {item.entry.host for item in work.items}
        for work in work_items
    } == {
        "example.com": {item.entry.host for item in items[:6]},
        "example.net": {"manual.example.net"},
    }
    assert loader.delegation_work_items()[0] is first
    assert all(not hasattr(item, "source_context") for item in items)

    assert first.delegation_profile is second.delegation_profile
    _assert_shared_profile_items(items, first.delegation_profile, payload["profiles"])


def _assert_shared_profile_items(
    items: list[ParsedInputDomain], delegation_profile: Mapping[str, Any], profiles: dict,
) -> None:
    added, ads, disabled, apex, hostonly, selected, terminal_manual = items
    assert ads.host_resolution_profile is apex.host_resolution_profile
    assert ads.ip_location_profile is apex.ip_location_profile
    for settings, expected in (
        (delegation_profile, profiles["delegation"][0]),
        (ads.host_resolution_profile, profiles["host_resolution"][0]),
        (ads.ip_location_profile, profiles["ip_location"][0]),
        (hostonly.host_resolution_profile, profiles["host_resolution"][1]),
    ):
        assert json.loads(json.dumps(settings, default=dict)) == expected
    assert hostonly.ip_location_profile is None
    assert added.manual_routing.manually_added
    assert selected.manual_routing.manually_selected_for_filtered
    assert terminal_manual.manual_routing.manually_added
    for item in (added, disabled, selected, terminal_manual):
        assert item.host_resolution_profile is None
        assert item.ip_location_profile is None
    _assert_profile_write_rejected(delegation_profile, "dns_query", {})


class _SupportsIndexedAssignment(ABC):
    """Recognize the class-level hook used by indexed assignment."""

    @staticmethod
    def supports(container: object) -> TypeGuard[_SupportsIndexedAssignment]:
        """Look up the current assignment hook on the container's class."""
        return any("__setitem__" in base.__dict__ for base in type(container).__mro__)

    @abstractmethod
    def __setitem__(self, key: str | int, value: object, /) -> None:
        raise NotImplementedError


def _assert_profile_write_rejected(container: object, key: str | int, value: object) -> None:
    if not _SupportsIndexedAssignment.supports(container):
        return
    read_item: object = getattr(container, "__getitem__", None)
    previous = read_item(key) if callable(read_item) else None
    with pytest.raises(TypeError):
        container[key] = value
    if callable(read_item):
        assert read_item(key) == previous


@pytest.mark.parametrize(
    "check_before_installing", [False, True], ids=["ready", "previously-read-only"],
)
def test_profile_write_check_probes_containers_without_indexed_reads(
    monkeypatch: pytest.MonkeyPatch, check_before_installing: bool,
) -> None:
    """Catch a successful indexed write even if the container only supports iteration."""
    class WritableIterable:
        """An iterable profile value that supports replacing its items."""

        def __init__(self) -> None:
            self.items = ["original"]

        def __iter__(self):
            return iter(self.items)

        def replace_item(self, key: int, value: str) -> None:
            """Replace an item when installed as the indexed assignment hook."""
            self.items[key] = value

    profile = WritableIterable()
    if check_before_installing:
        _assert_profile_write_rejected(profile, 0, "initial attempt")
    monkeypatch.setattr(
        WritableIterable, "__setitem__", WritableIterable.replace_item, raising=False,
    )
    with pytest.raises(pytest.fail.Exception, match="DID NOT RAISE"):
        _assert_profile_write_rejected(profile, 0, "replacement")
    assert list(profile) == ["replacement"]


@pytest.mark.parametrize(
    ("stage", "path", "replacement"),
    [
        ("delegation", ("dns_query", "timeout"), 10.0),
        ("delegation", ("dns_query", "default_resolvers", 0), {}),
        ("delegation", ("dns_query", "default_resolvers", 0, "weight"), 3),
        ("host_resolution", ("ecs", "enabled"), True),
        (
            "host_resolution",
            ("query_rate_limit", "providers", "google_public_dns", "qps_per_worker"),
            1.0,
        ),
        ("ip_location", ("policy", "include", "countries"), ["US"]),
        ("ip_location", ("policy", "include", "countries", 0), "US"),
    ],
    ids=[
        "delegation-settings",
        "delegation-resolvers",
        "delegation-resolver-entry",
        "host-ecs",
        "host-provider-limit",
        "ip-location-policy",
        "ip-location-countries",
    ],
)
def test_runtime_loader_shared_profile_settings_are_read_only(
    stage: str, path: tuple[str | int, ...], replacement: object,
) -> None:
    """Reject an indexed write to the resolved container for each profile path."""
    metadata = PreparedRuntimeMetadata.model_validate(_profiled_worker_metadata())
    loader = RuntimeItemLoader(prepared_metadata=metadata)
    first = loader.delegation_work_items()[0]
    ads = next(item for item in first.items if item.entry.host == "ads.example.com")
    profile: object = {
        "delegation": first.delegation_profile,
        "host_resolution": ads.host_resolution_profile,
        "ip_location": ads.ip_location_profile,
    }[stage]
    for key in path[:-1]:
        if isinstance(key, int):
            assert isinstance(profile, Sequence)
            profile = profile[key]
        else:
            assert isinstance(profile, Mapping)
            profile = profile[key]
    _assert_profile_write_rejected(profile, path[-1], replacement)


def test_run_worker_routes_shared_profile_references(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Run worker routes shared profile references."""
    result_path = _write_worker_handoff(tmp_path, _profiled_worker_metadata())
    delegation_calls: list[tuple[str, str]] = []
    host_calls: list[tuple[str, str]] = []
    ip_calls: list[tuple[str, tuple[str, ...]]] = []
    loaders: list[RuntimeItemLoader] = []

    def record_loader(**kwargs: Any) -> RuntimeItemLoader:
        assert isinstance(kwargs["prepared_metadata"], PreparedRuntimeMetadata)
        loader = RuntimeItemLoader(**kwargs)
        loaders.append(loader)
        return loader

    def discover_capacity(loader: RuntimeItemLoader) -> RuntimeDNSCapacityGroups:
        assert loaders == [loader]
        capacity = discover_dns_capacity_groups(loader)
        assert capacity.delegation == (
            DNSStageCapacityGroup("system_resolver", 60.0, 10, 32),
        )
        assert capacity.host_resolution == (
            DNSStageCapacityGroup("google_public_dns", 30.0, 5, 16),
            DNSStageCapacityGroup("system_resolver", 60.0, 10, 32),
        )
        return capacity

    async def delegation(
        checker: DelegationChecker, domain: str, **_: Any
    ) -> DelegationResult:
        delegation_calls.append((domain, checker.delegation_resolver_key()))
        if domain == "example.net":
            return DelegationResult(
                domain=domain,
                dns=DelegationDnsEvidence(ns_nxdomain=True),
                soa=DelegationSoaEvidence(soa_absent=True),
            )
        return DelegationResult(
            domain=domain,
            dns=DelegationDnsEvidence(ns_records_exist=True),
            nameservers=["ns1.example.com"],
        )

    async def host_resolution(
        checker: HostResolutionChecker, host: str, **_: Any
    ) -> HostResolutionResult:
        host_calls.append((host, checker.host_resolution_resolver_key()))
        return HostResolutionResult(
            host=host,
            dns=HostResolutionDnsEvidence(a_exists=True),
            addresses=HostResolutionAddressEvidence(
                ipv4_addresses={
                    "example.com": ["192.0.2.1"],
                    "www.example.com": ["192.0.2.1", "192.0.2.2"],
                    "ads.example.com": ["192.0.2.3"],
                    "hostonly.example.com": ["192.0.2.4"],
                }[host]
            ),
        )

    async def ip_location(
        provider: IPLocationProvider, ips: list[str]
    ) -> list[IPLocationResult]:
        ip_calls.append((provider.provider_name, tuple(ips)))
        return [
            IPLocationResult(
                ip=ip,
                provider=provider.provider_name,
                country_code="US" if ip == "192.0.2.3" else "CN",
                region_code="",
                region_name="",
                status="ok",
            )
            for ip in ips
        ]

    monkeypatch.setattr(executor, "RuntimeItemLoader", record_loader)
    monkeypatch.setattr(executor, "discover_dns_capacity_groups", discover_capacity)
    monkeypatch.setattr(lookup_services, "lookup_delegation_async", delegation)
    monkeypatch.setattr(lookup_services, "lookup_host_resolution_async", host_resolution)
    monkeypatch.setattr(lookup_services, "lookup_ip_locations_async", ip_location)
    monkeypatch.setenv("IP_LOCATION_IPINFO_TOKEN", "fixture-token")

    outcome = run_fixture_worker(
        worker_id=WORKER_ID, state_root=tmp_path
    )

    assert outcome["overall_conclusion"] == "success", outcome
    assert len(loaders) == 1
    _assert_profile_routing_results(result_path)
    _assert_profile_cache_ttls(tmp_path)
    system_key = "system_resolver|ecs=off|timeout=5.0|retry_backoff_base_seconds=1"
    google_key = "8.8.8.8|ecs=off|timeout=5.0|retry_backoff_base_seconds=1"
    assert sorted(delegation_calls) == [
        ("example.com", system_key),
        ("example.net", system_key),
    ]
    assert sorted(host_calls) == [
        ("ads.example.com", google_key),
        ("example.com", google_key),
        ("hostonly.example.com", system_key),
        ("www.example.com", google_key),
    ]
    assert sorted(ip_calls) == [
        ("ipinfo_lite", ("192.0.2.1", "192.0.2.2")),
        ("ipinfo_lite", ("192.0.2.3",)),
    ]


def _assert_profile_cache_ttls(state_root: Path) -> None:
    """Check profile-specific expiration and the existing zero-TTL behavior."""
    cache_path = worker_cache_path(state_root,
        worker_id=WORKER_ID
    )
    with closing(sqlite3.connect(f"{cache_path.as_uri()}?mode=ro", uri=True)) as database:
        delegation = database.execute(
            "SELECT domain, checked_at, expires_at FROM delegation_history"
        )
        assert {
            domain: parse_cache_timestamp(expires) - parse_cache_timestamp(checked)
            for domain, checked, expires in delegation
        } == {"example.com": timedelta(days=5), "example.net": timedelta(0)}
        host_resolution = database.execute(
            "SELECT host, checked_at, expires_at FROM host_resolution_history"
        )
        # hostonly.example.com has a resolved TTL of zero, so it creates no row.
        assert {
            host: parse_cache_timestamp(expires) - parse_cache_timestamp(checked)
            for host, checked, expires in host_resolution
        } == dict.fromkeys(
            ("ads.example.com", "example.com", "www.example.com"), timedelta(days=7)
        )


def _assert_profile_routing_results(result_path: Path) -> None:
    envelope = load_worker_aggregate_manifest(result_path, worker_id=WORKER_ID)
    assert {
        row.registrable_domain: row.disposition
        for row in envelope.registrable_domain_results
    } == {"example.com": "actionable", "example.net": "unactionable"}
    input_results = {row.input_domain: row for row in envelope.input_domain_results}
    assert {domain: row.route_code for domain, row in input_results.items()} == {
        "added.example.com": "manually_added_to_filtered_actionable",
        "ads.example.com": "ip_location_to_review_policy_rejected",
        "disabled.example.com": "host_resolution_to_filtered_skipped",
        "example.com": "ip_location_to_filtered_policy_accepted",
        "hostonly.example.com": "host_resolution_to_filtered_resolves",
        "selected.example.com": "manually_selected_for_filtered_to_filtered",
        "manual.example.net": "delegation_to_unactionable_ns_nxdomain_soa_absent",
    }
    assert {
        domain: [result.host for result in row.host_resolution_results]
        for domain, row in input_results.items()
        if row.host_resolution_results
    } == {
        "ads.example.com": ["ads.example.com"],
        "example.com": ["example.com", "www.example.com"],
        "hostonly.example.com": ["hostonly.example.com"],
    }


def test_run_worker_writes_empty_assignment_results(tmp_path: Path) -> None:
    """Run worker writes empty assignment results."""
    result_path = _write_worker_handoff(
        tmp_path,
        {
            "profiles": {"delegation": [], "host_resolution": [], "ip_location": []},
            "delegation_roots": {},
        },
    )

    outcome = run_fixture_worker(
        worker_id=WORKER_ID, state_root=tmp_path
    )

    assert outcome["overall_conclusion"] == "success", outcome
    assert tmp_path / outcome["handoff_path"] == result_path
    envelope = load_worker_aggregate_manifest(result_path, worker_id=WORKER_ID)
    assert envelope.registrable_domain_results == []
    assert envelope.input_domain_results == []


def test_worker_updates_restored_cache_and_hands_off_both_rows(tmp_path, monkeypatch):
    """Verify worker updates restored cache and hands off both rows."""
    roots = {"example.com": {"example.com"}, "example.net": {"example.net"}}
    metadata = validated_worker_assignment(roots).to_manifest_payload()
    metadata["profiles"]["delegation"] = [_delegation_profile()]
    result = _write_worker_handoff(tmp_path, metadata)
    assignment = prepare_worker_handoff_path(state_root=tmp_path, worker_id=WORKER_ID)
    cache = tmp_path / "restored" / "worker.sqlite3"
    now = datetime(2026, 1, 2, tzinfo=timezone.utc)
    calls = []

    async def lookup(_checker, domain, **_kwargs):
        calls.append(domain)
        return DelegationResult(
            domain=domain, dns=DelegationDnsEvidence(ns_records_exist=True),
            nameservers=["ns.example.net"],
        )

    monkeypatch.setattr(lookup_services, "utc_now", lambda: now)
    monkeypatch.setattr(lookup_services, "lookup_delegation_async", lookup)
    with closing(CacheRepository.load(cache)) as restored:
        restored.put_delegation(DelegationCacheWriteRequest(
            identity=CacheIdentity(
                name="example.com",
                resolver_key="system_resolver|ecs=off|timeout=5.0|retry_backoff_base_seconds=1",
            ),
            dns=DelegationDnsEvidence(ns_records_exist=True),
            soa=DelegationSoaEvidence(),
            no_nameservers=False,
            nameservers=["ns.example.com"],
            timestamps=CacheTimestamps(checked_at=now - timedelta(days=1), ttl_days=5),
        ))
        assert cache.with_name(cache.name + "-wal").stat().st_size > 32
        assert main([
            "worker", "--prepare-to-worker-handoff", str(assignment),
            "--worker-to-aggregate-handoff", str(result),
            "--worker-cache", str(cache),
        ]) == 0

    assert calls == ["example.net"]
    handoff = load_worker_aggregate_manifest(result, worker_id=WORKER_ID)
    merged = tmp_path / "aggregate.sqlite3"
    assert handoff.cache is not None
    assert merge_worker_caches([handoff.cache], target_path=merged)["merged_cache_count"] == 1
    for database in (cache, merged):
        with closing(sqlite3.connect(database)) as connection:
            assert connection.execute(
                "SELECT domain, nameservers FROM delegation_history ORDER BY domain"
            ).fetchall() == [
                ("example.com", '["ns.example.com"]'),
                ("example.net", '["ns.example.net"]'),
            ]


def test_result_envelope_rejects_source_attribution_fields() -> None:
    """Result envelope rejects source attribution fields."""
    payload = _envelope()
    payload["input_domain_results"][0]["source_id"] = "source-a"

    with pytest.raises(ValidationError, match="extra_forbidden"):
        WorkerDomainResultsEnvelope.model_validate(payload)


def test_result_validation_requires_exact_assignment_coverage() -> None:
    """Verify result validation requires exact assignment coverage."""
    envelope = WorkerDomainResultsEnvelope.model_validate(_envelope("ads.example.com"))
    assignment = validated_worker_assignment({"example.com": {"ads.example.com"}})
    validate_assignment_coverage(assignment, envelope)

    different_assignment = validated_worker_assignment({"example.com": {"example.com"}})
    with pytest.raises(ValueError, match="do not match assigned domains"):
        validate_assignment_coverage(different_assignment, envelope)


@pytest.mark.parametrize("kind", ["raw", "unvalidated-model", "mutated-model"])
def test_result_coverage_rejects_unvalidated_assignments(kind: str) -> None:
    """Verify result coverage rejects unvalidated assignments."""
    result_host = "cdn.example.com"
    envelope = WorkerDomainResultsEnvelope.model_validate(_envelope(result_host))
    if kind == "raw":
        assignment = {"example.com": {result_host}}
    else:
        assigned_host = "ads.example.com" if kind == "mutated-model" else result_host
        assignment = validated_worker_assignment({"example.com": {assigned_host}})
        roots = assignment.delegation_roots
        if kind == "unvalidated-model":
            assignment = PreparedRuntimeMetadata.model_construct(
                profiles=assignment.profiles, delegation_roots=roots
            )
        else:
            domains = roots["example.com"].input_domains
            domains[result_host] = domains.pop(assigned_host)

    with pytest.raises(TypeError, match="validated Prepare assignment"):
        validate_assignment_coverage(assignment, envelope)


def test_result_envelope_rejects_public_suffix_validation_route() -> None:
    """Result envelope rejects public suffix validation route."""
    payload = {
        "registrable_domain_results": [actionable_root_row()],
        "input_domain_results": [
            {
                **filtered_input_row(),
                "route": "review",
                "route_code": "input_validation_to_review_public_suffix",
                "route_reason": "input is a public suffix rather than a registrable host",
            }
        ],
    }

    with pytest.raises(
        ValidationError,
        match="input-domain route does not match its terminal route code",
    ):
        WorkerDomainResultsEnvelope.model_validate(payload)


def test_writer_emits_only_the_two_closed_result_collections() -> None:
    """Writer emits only the two closed result collections."""
    collector = WorkerResultCollector(
        assignment=validated_worker_assignment({"example.com": {"example.com"}}),
    )
    collect_filtered_worker_result(collector, "example.com")
    payload = collector.finish()
    assert set(payload.model_dump(mode="json")) == {
        "registrable_domain_results", "input_domain_results",
    }
    assert payload.input_domain_results[0].input_domain == "example.com"
