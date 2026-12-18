"""Shared DNS admission and circuit behavior."""

from concurrent.futures import ThreadPoolExecutor
from threading import Event
from types import SimpleNamespace

import dns.exception
import dns.message
import dns.rcode
import dns.resolver
import pytest

from workflow_pipeline.worker.delegation.query_coordinator import DelegationQueryCoordinator
from workflow_pipeline.worker.dns_query import query_coordinator as dns_queries
from workflow_pipeline.worker.dns_query.endpoints import DNSEndpoint
from workflow_pipeline.worker.host_resolution.query_coordinator import (
    HostResolutionQueryCoordinator,
)


def _endpoint(provider, address, resolve, weight=1):
    return DNSEndpoint(provider, address, SimpleNamespace(resolve=resolve), weight)


def _coordinator(
    state: dns_queries.DNSQueryCoordinatorState,
    endpoints: list[DNSEndpoint],
    coordinator: type[dns_queries.DNSQueryCoordinatorBase] = DelegationQueryCoordinator,
) -> dns_queries.DNSQueryCoordinatorBase:
    config = dns_queries.DNSQueryCoordinatorConfig(
        rate_limit_enabled=True,
        provider_limits={
            endpoint.provider: dns_queries.DNSProviderRateLimit(1000, 12, 1)
            for endpoint in endpoints
        },
    )
    return coordinator(
        endpoints=endpoints,
        resolver_key="test",
        config=config,
        options=dns_queries.DNSQueryCoordinatorOptions(
            coordinator_state=state, retry_backoff_base_seconds=0.001,
        ),
    )


def test_saturated_provider_leaves_slot_on_another_provider_usable() -> None:
    """Admit the next stage on a healthy provider while another is occupied."""
    entered, release = Event(), Event()

    def pending(name, record_type):
        assert (name, record_type) == ("one.example", "NS")
        entered.set()
        assert release.wait(3)
        return "pending answer"

    state = dns_queries.DNSQueryCoordinatorState()
    preferred = _endpoint("preferred", "192.0.2.10", pending, weight=100)
    alternative = _endpoint("alternative", "192.0.2.11", lambda *_: "alternative answer")
    delegation = _coordinator(state, [preferred, alternative])
    host_resolution = _coordinator(state, [preferred, alternative], HostResolutionQueryCoordinator)
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(delegation.resolve, "one.example", "NS", 1)
        try:
            assert entered.wait(1)
            second = pool.submit(host_resolution.resolve, "two.example", "A", 1)
            assert second.result(timeout=1) == "alternative answer"
        finally:
            release.set()
        assert first.result(timeout=1) == "pending answer"


@pytest.mark.parametrize("error_code", [None, dns.rcode.REFUSED])
def test_circuit_skips_repeated_failures_across_stages_but_is_worker_local(error_code) -> None:
    """Share endpoint health across stages of the same Worker."""
    failing_names = []

    def fail(name, record_type):
        failing_names.append(name)
        if error_code is None:
            raise dns.exception.Timeout
        request = dns.message.make_query(name, record_type)
        response = dns.message.make_response(request)
        response.set_rcode(error_code)
        raise dns.resolver.NoNameservers(
            request=request, errors=[("192.0.2.10", False, 53, "REFUSED", response)]
        )

    state = dns_queries.DNSQueryCoordinatorState()
    endpoints = [
        _endpoint("failing", "192.0.2.10", fail, weight=100),
        _endpoint("healthy", "192.0.2.11", lambda *_: "answer"),
    ]
    delegation = _coordinator(state, endpoints)
    for i in range(3):
        assert delegation.resolve(f"distinct-{i}.example", "NS", 2) == "answer"
    host_resolution = _coordinator(state, endpoints, HostResolutionQueryCoordinator)
    assert host_resolution.resolve("other.example", "A", 1) == "answer"
    assert failing_names == [f"distinct-{i}.example" for i in range(3)]

    separate_worker = _coordinator(dns_queries.DNSQueryCoordinatorState(), endpoints)
    assert separate_worker.resolve("separate.example", "NS", 2) == "answer"
    assert failing_names[-1] == "separate.example"


def test_only_one_recovery_probe_can_close_a_circuit_on_negative_dns_answer(monkeypatch) -> None:
    """Reserve a single recovery probe and recognize NXDOMAIN as responsiveness."""
    now = [100.0]
    monkeypatch.setattr(
        dns_queries, "time", SimpleNamespace(monotonic=lambda: now[0], sleep=lambda _: None)
    )
    probe_entered, release = Event(), Event()

    def unreliable(name, record_type):
        assert record_type == "NS"
        if name == "probe.example":
            probe_entered.set()
            assert release.wait(3)
            raise dns.resolver.NXDOMAIN
        if name == "recovered.example":
            return "recovered answer"
        raise dns.exception.Timeout

    endpoints = [
        _endpoint("failing", "192.0.2.10", unreliable, weight=100),
        _endpoint("healthy", "192.0.2.11", lambda *_: "alternative answer"),
    ]
    coordinator = _coordinator(dns_queries.DNSQueryCoordinatorState(), endpoints)
    for i in range(3):
        assert coordinator.resolve(f"failure-{i}.example", "NS", 2) == "alternative answer"
    now[0] += 31
    with ThreadPoolExecutor(max_workers=2) as pool:
        probe = pool.submit(coordinator.resolve, "probe.example", "NS", 1)
        try:
            assert probe_entered.wait(1)
            ordinary = pool.submit(coordinator.resolve, "ordinary.example", "NS", 1)
            assert ordinary.result(timeout=1) == "alternative answer"
        finally:
            release.set()
        with pytest.raises(dns.resolver.NXDOMAIN):
            probe.result(timeout=1)
    assert coordinator.resolve("recovered.example", "NS", 1) == "recovered answer"


def test_open_pool_reports_admission_failure_without_making_an_attempt(monkeypatch) -> None:
    """Count only actual DNS queries when the open circuit blocks admission."""
    monkeypatch.setattr(
        dns_queries, "time", SimpleNamespace(monotonic=lambda: 100.0, sleep=lambda _: None)
    )
    tried = []

    def fail(name, record_type):
        tried.append((name, record_type))
        raise dns.exception.Timeout

    endpoint = _endpoint("failing", "192.0.2.10", fail)
    coordinator = _coordinator(dns_queries.DNSQueryCoordinatorState(), [endpoint])
    names = [f"failure-{i}.example" for i in range(3)]
    for name in names:
        with pytest.raises(dns_queries.DNSQueryExhaustedError) as failed:
            coordinator.resolve(name, "NS", 1)
        assert failed.value.attempts == 1
    with pytest.raises(
        dns_queries.DNSQueryExhaustedError, match="no available DNS endpoint"
    ) as blocked:
        coordinator.resolve("blocked.example", "SOA", 4)
    assert blocked.value.attempts == 0
    assert tried == [(name, "NS") for name in names]


def test_servfail_for_distinct_names_does_not_open_endpoint_circuit() -> None:
    """Keep admitting queries when the resolver responds with SERVFAIL."""
    tried = []

    def servfail(name, record_type):
        tried.append(name)
        request = dns.message.make_query(name, record_type)
        response = dns.message.make_response(request)
        response.set_rcode(dns.rcode.SERVFAIL)
        raise dns.resolver.NoNameservers(
            request=request, errors=[("192.0.2.10", False, 53, "SERVFAIL", response)]
        )

    endpoint = _endpoint("responsive", "192.0.2.10", servfail)
    coordinator = _coordinator(dns_queries.DNSQueryCoordinatorState(), [endpoint])
    names = [f"failure-{i}.example" for i in range(4)]
    for name in names:
        with pytest.raises(dns_queries.DNSQueryExhaustedError) as failed:
            coordinator.resolve(name, "NS", 1)
        assert failed.value.attempts == 1
    assert tried == names
