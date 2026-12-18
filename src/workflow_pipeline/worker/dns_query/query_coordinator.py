"""Shared DNS query coordination, balancing, and provider rate limiting."""

from __future__ import annotations

import dataclasses
import json
import logging
import threading
import time
from typing import Any

import dns.exception
import dns.rcode
import dns.resolver

from workflow_pipeline.worker.dns_query.endpoints import (
    DNSEndpoint,
    PROVIDER_SYSTEM_RESOLVER,
    SYSTEM_NAMESERVER,
)

logger = logging.getLogger(__name__)

_CIRCUIT_FAILURE_THRESHOLD = 3
_CIRCUIT_FAILURE_WINDOW_SECONDS = 60.0
_CIRCUIT_INITIAL_COOLDOWN_SECONDS = 30.0
_CIRCUIT_MAX_COOLDOWN_SECONDS = 120.0


@dataclasses.dataclass(frozen=True)
class DNSProviderRateLimit:
    """Provider-specific worker-local DNS query limits."""

    qps_per_worker: float
    burst: int
    max_pending: int


@dataclasses.dataclass(frozen=True)
class DNSTokenBucketSnapshot:
    """Point-in-time token bucket capacity without consuming a token."""

    capacity: int
    available_tokens: float


@dataclasses.dataclass(frozen=True)
class DNSPendingQuerySnapshot:
    """Point-in-time pending-query capacity."""

    max_pending: int
    in_use: int
    available: int


@dataclasses.dataclass(frozen=True)
class DNSProviderTokenCapacity:
    """Provider token bucket capacity snapshot."""

    qps_per_worker: float | None
    burst: int | None
    available_tokens: float | None


@dataclasses.dataclass(frozen=True)
class DNSProviderPendingCapacity:
    """Provider pending-query capacity snapshot."""

    max_pending: int | None
    in_use: int
    available: int | None


@dataclasses.dataclass(frozen=True)
class DNSProviderCapacitySnapshot:
    """Process-local DNS provider capacity and recent pressure."""

    provider: str
    token: DNSProviderTokenCapacity
    pending: DNSProviderPendingCapacity
    recent_pressure: bool

    @property
    def qps_per_worker(self) -> float | None:
        """Return configured per-worker provider QPS."""
        return self.token.qps_per_worker

    @property
    def burst(self) -> int | None:
        """Return configured provider burst size."""
        return self.token.burst

    @property
    def max_pending(self) -> int | None:
        """Return configured pending-query limit."""
        return self.pending.max_pending

    @property
    def available_tokens(self) -> float | None:
        """Return currently available provider tokens."""
        return self.token.available_tokens

    @property
    def pending_available(self) -> int | None:
        """Return currently available pending slots."""
        return self.pending.available


@dataclasses.dataclass(frozen=True)
class DNSQueryCoordinatorConfig:
    """Normalized query coordination settings used by the registry key."""

    rate_limit_enabled: bool
    provider_limits: dict[str, DNSProviderRateLimit]


@dataclasses.dataclass(frozen=True)
class DNSQueryAttemptFailure:
    """One retryable failure observed while resolving a single DNS query."""

    attempt: int
    provider: str
    nameserver: str
    error_type: str


@dataclasses.dataclass(frozen=True)
class DNSQueryLogContext:
    """Stable DNS query log identity."""

    endpoint: DNSEndpoint
    name: str
    record_type: str
    stage: str
    attempt_index: int
    query_id: str


@dataclasses.dataclass(frozen=True)
class DNSQueryLogEvent:
    """Structured DNS query telemetry shared by success and retry logging."""

    context: DNSQueryLogContext
    answer: Any | None = None
    error: Exception | None = None

    @property
    def endpoint(self) -> DNSEndpoint:
        """Return the selected DNS endpoint."""
        return self.context.endpoint

    @property
    def name(self) -> str:
        """Return the DNS owner name."""
        return self.context.name

    @property
    def record_type(self) -> str:
        """Return the DNS record type."""
        return self.context.record_type

    @property
    def stage(self) -> str:
        """Return the worker DNS stage."""
        return self.context.stage

    @property
    def attempt_index(self) -> int:
        """Return the zero-based attempt index."""
        return self.context.attempt_index

    @property
    def query_id(self) -> str:
        """Return the stable query id."""
        return self.context.query_id


@dataclasses.dataclass(frozen=True)
class DNSQueryExhaustedRequest:
    """Request payload for one exhausted DNS query error."""

    name: str
    record_type: str
    attempts: int
    last_error: Exception
    failures: list[DNSQueryAttemptFailure]


@dataclasses.dataclass(frozen=True)
class DNSCoordinatorRegistryRequest:
    """Request payload for DNS query coordinator registry lookup."""

    coordinator_cls: type["DNSQueryCoordinatorBase"]
    registry_key: str
    endpoints: list[DNSEndpoint]
    resolver_key: str
    config: DNSQueryCoordinatorConfig
    admission_timeout_seconds: float
    retry_backoff_base_seconds: float = 1.0


@dataclasses.dataclass(frozen=True)
class _EndpointReservation:
    """An admitted endpoint and the circuit generation that admitted it."""

    index: int
    generation: int


DNSProviderPolicyKey = tuple[str, float, int, int]


class DNSQueryExhaustedError(Exception):
    """Raised after one DNS query exhausts its retry budget."""

    def __init__(self, request: DNSQueryExhaustedRequest) -> None:
        super().__init__(str(request.last_error))
        self.name = request.name
        self.record_type = request.record_type
        self.attempts = request.attempts
        self.last_error = request.last_error
        self.failures = list(request.failures)


class _DNSAdmissionError(Exception):
    """The lookup could not reserve an endpoint before its admission limit."""


@dataclasses.dataclass
class _EndpointCircuit:
    """Health for one resolver endpoint, guarded by the Worker admission condition."""

    failures: dict[str, float] = dataclasses.field(default_factory=dict)
    retry_at: float | None = None
    probe_in_flight: bool = False
    generation: int = 0
    cooldown_seconds: float = _CIRCUIT_INITIAL_COOLDOWN_SECONDS

    def delay(self, now: float) -> float | None:
        """Return time until admissible, or wait for the active probe to finish."""
        if self.probe_in_flight:
            return None
        return 0.0 if self.retry_at is None else max(0.0, self.retry_at - now)

    def admit(self) -> int:
        """Claim the single recovery probe when the circuit was open."""
        self.probe_in_flight = self.retry_at is not None
        return self.generation

    def complete(
        self, *, endpoint: DNSEndpoint, generation: int, name: str,
        responsive: bool | None,
    ) -> None:
        """Apply a response, endpoint failure, or inconclusive completion."""
        if generation != self.generation:
            return
        was_probe = self.probe_in_flight
        self.probe_in_flight = False
        address = endpoint.address or SYSTEM_NAMESERVER
        if responsive is True:
            self.failures.clear()
            self.retry_at = None
            self.cooldown_seconds = _CIRCUIT_INITIAL_COOLDOWN_SECONDS
            if was_probe:
                logger.info(
                    "DNS endpoint circuit closed provider=%s nameserver=%s",
                    endpoint.provider, address,
                )
            return

        now = time.monotonic()
        if not was_probe:
            if responsive is None:
                return
            self.failures = {
                owner: when for owner, when in self.failures.items()
                if now - when <= _CIRCUIT_FAILURE_WINDOW_SECONDS
            }
            self.failures[name.rstrip(".").lower()] = now
            if len(self.failures) < _CIRCUIT_FAILURE_THRESHOLD:
                return
        elif responsive is False:
            self.cooldown_seconds = min(
                self.cooldown_seconds * 2.0, _CIRCUIT_MAX_COOLDOWN_SECONDS
            )

        # Older in-flight attempts must not change the state of a newer probe.
        self.generation += 1
        self.retry_at = now + self.cooldown_seconds
        self.failures.clear()
        logger.info(
            "DNS endpoint circuit opened provider=%s nameserver=%s cooldown_seconds=%.1f "
            "recovery_probe=%s",
            endpoint.provider, address, self.cooldown_seconds, was_probe,
        )


@dataclasses.dataclass
class DNSQuerySelectionState:
    """Mutable selection state shared across queries in one coordinator."""

    endpoint_weights: tuple[int, ...]
    total_weight: int
    current_weights: list[int]
    position_lock: threading.Lock
    query_counter: int
    query_counter_lock: threading.Lock


class TokenBucketRateLimiter:
    """Thread-safe token bucket for one DNS provider."""

    def __init__(self, *, qps: float, burst: int) -> None:
        self.qps = max(float(qps), 0.001)
        self.capacity = max(int(burst), 1)
        self._tokens = float(self.capacity)
        self._updated_at = time.monotonic()
        self._lock = threading.Lock()
        self._pressure_events: list[float] = []

    def _refill_locked(self, now: float) -> None:
        """Refill tokens using a caller-held lock."""
        elapsed = max(now - self._updated_at, 0.0)
        self._tokens = min(self.capacity, self._tokens + elapsed * self.qps)
        self._updated_at = now

    def try_acquire(self) -> bool:
        """Reserve one token if immediately available."""
        with self._lock:
            self._refill_locked(time.monotonic())
            if self._tokens < 1.0:
                self._record_pressure_locked(time.monotonic())
                return False
            self._tokens -= 1.0
            return True

    def seconds_until_available(self) -> float:
        """Return the current wait until a token should be available."""
        with self._lock:
            self._refill_locked(time.monotonic())
            if self._tokens >= 1.0:
                return 0.0
            return (1.0 - self._tokens) / self.qps

    def snapshot(self) -> DNSTokenBucketSnapshot:
        """Return current token capacity without consuming a token."""
        with self._lock:
            self._refill_locked(time.monotonic())
            return DNSTokenBucketSnapshot(
                capacity=self.capacity,
                available_tokens=max(self._tokens, 0.0),
            )

    def has_recent_pressure(self, *, window_seconds: float) -> bool:
        """Return whether token pressure was observed within the window."""
        with self._lock:
            self._prune_pressure_events_locked(
                now=time.monotonic(), window_seconds=window_seconds
            )
            return bool(self._pressure_events)

    def _record_pressure_locked(self, now: float) -> None:
        """Record a token wait/shortage event using a caller-held lock."""
        self._pressure_events.append(now)

    def _prune_pressure_events_locked(
        self, *, now: float, window_seconds: float
    ) -> None:
        """Drop pressure events older than the configured window."""
        cutoff = now - max(float(window_seconds), 0.0)
        self._pressure_events = [
            event_at for event_at in self._pressure_events if event_at >= cutoff
        ]


class PendingQueryLimiter:
    """Thread-safe pending-query guard for one DNS provider."""

    def __init__(self, max_pending: int) -> None:
        self._max_pending = max(1, int(max_pending))
        self._lock = threading.Lock()
        self._in_use = 0
        self._last_pressure_at: float | None = None

    def try_acquire(self) -> bool:
        """Reserve a pending slot without waiting on this provider."""
        with self._lock:
            if self._in_use >= self._max_pending:
                self._last_pressure_at = time.monotonic()
                return False
            self._in_use += 1
            return True

    def release(self) -> None:
        """Release an admitted pending slot."""
        with self._lock:
            self._in_use -= 1

    def snapshot(self) -> DNSPendingQuerySnapshot:
        """Return current pending slot usage."""
        with self._lock:
            in_use = self._in_use
        return DNSPendingQuerySnapshot(
            max_pending=self._max_pending,
            in_use=in_use,
            available=max(self._max_pending - in_use, 0),
        )

    def has_recent_pressure(self, *, window_seconds: float) -> bool:
        """Return whether pending-slot pressure was observed within the window."""
        with self._lock:
            cutoff = time.monotonic() - max(float(window_seconds), 0.0)
            return self._last_pressure_at is not None and self._last_pressure_at >= cutoff


@dataclasses.dataclass(frozen=True)
class _EndpointAdmission:
    """Worker-owned admission resources used by one resolver pool."""

    condition: threading.Condition
    circuits: list[_EndpointCircuit]
    tokens: dict[str, TokenBucketRateLimiter]
    pending: dict[str, PendingQueryLimiter]


@dataclasses.dataclass
class DNSQueryCoordinatorState:
    """Worker-local DNS coordinator and provider limiter state."""

    coordinator_lock: threading.Lock = dataclasses.field(default_factory=threading.Lock)
    coordinators: dict[str, "DNSQueryCoordinatorBase"] = dataclasses.field(
        default_factory=dict
    )
    limiter_lock: threading.Lock = dataclasses.field(default_factory=threading.Lock)
    token_limiters: dict[DNSProviderPolicyKey, TokenBucketRateLimiter] = (
        dataclasses.field(default_factory=dict)
    )
    pending_limiters: dict[DNSProviderPolicyKey, PendingQueryLimiter] = (
        dataclasses.field(default_factory=dict)
    )
    admission_condition: threading.Condition = dataclasses.field(
        default_factory=threading.Condition
    )
    circuits: dict[tuple[str, str | None], _EndpointCircuit] = dataclasses.field(
        default_factory=dict
    )

    def endpoint_circuits(self, endpoints: list[DNSEndpoint]) -> list[_EndpointCircuit]:
        """Share health across a Worker's profiles for identifiable endpoints."""
        with self.admission_condition:
            return [
                self.circuits.setdefault((endpoint.provider, endpoint.address), _EndpointCircuit())
                if endpoint.address is not None or endpoint.provider == PROVIDER_SYSTEM_RESOLVER
                else _EndpointCircuit()
                for endpoint in endpoints
            ]

    def build_limiters(
        self,
        *,
        config: DNSQueryCoordinatorConfig,
        endpoints: list[DNSEndpoint] | None = None,
    ) -> tuple[dict[str, TokenBucketRateLimiter], dict[str, PendingQueryLimiter]]:
        """Return state-owned worker-local provider limiter state."""
        if not config.rate_limit_enabled:
            return {}, {}
        endpoint_providers = (
            {endpoint.provider for endpoint in endpoints}
            if endpoints is not None
            else set()
        )
        rate_limiters: dict[str, TokenBucketRateLimiter] = {}
        pending_limiters: dict[str, PendingQueryLimiter] = {}
        with self.limiter_lock:
            for provider in sorted(endpoint_providers):
                limit = config.provider_limits.get(provider)
                if limit is None:
                    continue
                provider_policy_key = _provider_policy_key(provider, limit)
                if provider_policy_key not in self.token_limiters:
                    self.token_limiters[provider_policy_key] = TokenBucketRateLimiter(
                        qps=limit.qps_per_worker,
                        burst=limit.burst,
                    )
                if provider_policy_key not in self.pending_limiters:
                    self.pending_limiters[provider_policy_key] = PendingQueryLimiter(
                        limit.max_pending
                    )
                rate_limiters[provider] = self.token_limiters[provider_policy_key]
                pending_limiters[provider] = self.pending_limiters[provider_policy_key]
        return rate_limiters, pending_limiters

    def provider_capacity_snapshot(
        self, *, rate_limit_enabled: bool, pressure_window_seconds: float
    ) -> tuple[DNSProviderCapacitySnapshot, ...]:
        """Return deduped provider-policy capacity snapshots."""
        if not rate_limit_enabled:
            return (
                DNSProviderCapacitySnapshot(
                    provider="unlimited",
                    token=DNSProviderTokenCapacity(
                        qps_per_worker=None,
                        burst=None,
                        available_tokens=None,
                    ),
                    pending=DNSProviderPendingCapacity(
                        max_pending=None,
                        in_use=0,
                        available=None,
                    ),
                    recent_pressure=False,
                ),
            )
        snapshots: list[DNSProviderCapacitySnapshot] = []
        with self.limiter_lock:
            for provider_policy_key in sorted(self.token_limiters):
                provider, qps_per_worker, burst, max_pending = provider_policy_key
                token_limiter = self.token_limiters[provider_policy_key]
                pending_limiter = self.pending_limiters[provider_policy_key]
                token_snapshot = token_limiter.snapshot()
                pending_snapshot = pending_limiter.snapshot()
                recent_pressure = token_limiter.has_recent_pressure(
                    window_seconds=pressure_window_seconds
                ) or pending_limiter.has_recent_pressure(
                    window_seconds=pressure_window_seconds
                )
                snapshots.append(
                    DNSProviderCapacitySnapshot(
                        provider=provider,
                        token=DNSProviderTokenCapacity(
                            qps_per_worker=qps_per_worker,
                            burst=burst,
                            available_tokens=token_snapshot.available_tokens,
                        ),
                        pending=DNSProviderPendingCapacity(
                            max_pending=max_pending,
                            in_use=pending_snapshot.in_use,
                            available=pending_snapshot.available,
                        ),
                        recent_pressure=recent_pressure,
                    )
                )
        return tuple(snapshots)

    def get_or_create(
        self, request: DNSCoordinatorRegistryRequest
    ) -> "DNSQueryCoordinatorBase":
        """Return a shared coordinator for one normalized stage resolver profile."""
        stage_key = f"{request.coordinator_cls.stage}|{request.registry_key}"
        with self.coordinator_lock:
            coordinator = self.coordinators.get(stage_key)
            if coordinator is None:
                coordinator = request.coordinator_cls(
                    endpoints=request.endpoints,
                    resolver_key=request.resolver_key,
                    config=request.config,
                    options=DNSQueryCoordinatorOptions(
                        admission_timeout_seconds=request.admission_timeout_seconds,
                        retry_backoff_base_seconds=request.retry_backoff_base_seconds,
                        coordinator_state=self,
                    ),
                )
                self.coordinators[stage_key] = coordinator
            return coordinator


@dataclasses.dataclass(frozen=True)
class DNSQueryCoordinatorOptions:
    """Optional coordinator construction controls."""

    retry_backoff_base_seconds: float = 1.0
    admission_timeout_seconds: float = 5.0
    coordinator_state: DNSQueryCoordinatorState | None = None


_DEFAULT_COORDINATOR_STATE = DNSQueryCoordinatorState()


def default_dns_query_coordinator_state() -> DNSQueryCoordinatorState:
    """Return the process-local default DNS coordinator state."""
    return _DEFAULT_COORDINATOR_STATE


def _provider_policy_key(
    provider: str, limit: DNSProviderRateLimit
) -> DNSProviderPolicyKey:
    """Return the worker-local static limiter key for one provider policy."""
    return (
        provider,
        float(limit.qps_per_worker),
        int(limit.burst),
        int(limit.max_pending),
    )


class DNSQueryCoordinatorBase:
    """Resolve one DNS stage through a balanced worker-local endpoint pool.

    The limiter is intentionally process-local. Observed GitHub matrix runs
    rarely share IPv4 egress, so the scheduler assumes distinct worker IPs and
    avoids cross-worker DNS budget coordination by design.
    """

    stage = ""

    def __init__(
        self,
        *,
        endpoints: list[DNSEndpoint],
        resolver_key: str,
        config: DNSQueryCoordinatorConfig,
        options: DNSQueryCoordinatorOptions = DNSQueryCoordinatorOptions(),
    ) -> None:
        if not endpoints:
            raise ValueError("DNS query coordinator requires at least one endpoint")
        if not self.stage:
            raise ValueError("DNS query coordinator subclass must define a stage")
        self.endpoints = list(endpoints)
        self._resolver_key = resolver_key
        coordinator_state = (
            options.coordinator_state or default_dns_query_coordinator_state()
        )
        circuits = coordinator_state.endpoint_circuits(self.endpoints)
        self._admission_timeout_seconds = options.admission_timeout_seconds
        self._retry_backoff_base_seconds = max(
            float(options.retry_backoff_base_seconds), 0.001
        )
        endpoint_weights = self._endpoint_weights()
        self._selection = DNSQuerySelectionState(
            endpoint_weights=endpoint_weights,
            total_weight=sum(endpoint_weights),
            current_weights=[0] * len(self.endpoints),
            position_lock=threading.Lock(),
            query_counter=0,
            query_counter_lock=threading.Lock(),
        )
        tokens, pending = coordinator_state.build_limiters(
            config=config,
            endpoints=self.endpoints,
        )
        self._admission = _EndpointAdmission(
            coordinator_state.admission_condition, circuits, tokens, pending,
        )

    def resolver_key(self) -> str:
        """Return the pool-level resolver cache key."""
        return self._resolver_key

    @property
    def primary_resolver(self) -> Any:
        """Return the first endpoint resolver in this coordinator."""
        return self.endpoints[0].resolver

    def _endpoint_weights(self) -> tuple[int, ...]:
        """Return normalized positive first-attempt weights for all endpoints."""
        return tuple(max(1, int(endpoint.weight)) for endpoint in self.endpoints)

    def _next_query_id(self) -> str:
        """Return a process-local identifier for one coordinator-owned query."""
        with self._selection.query_counter_lock:
            self._selection.query_counter += 1
            return f"dnsq-{self._selection.query_counter}"

    def _select_first_endpoint_index(self) -> int:
        """Return the smooth weighted first endpoint index for one query."""
        if not self._selection.endpoint_weights:
            raise RuntimeError("DNS query coordinator requires at least one endpoint")
        if len(self._selection.endpoint_weights) == 1:
            return 0
        with self._selection.position_lock:
            current_weights = self._selection.current_weights
            for index, weight in enumerate(self._selection.endpoint_weights):
                current_weights[index] += weight
            endpoint_index = max(
                range(len(current_weights)),
                key=lambda index: current_weights[index],
            )
            current_weights[endpoint_index] -= self._selection.total_weight
            return endpoint_index

    def _reserve_endpoint(
        self,
        *,
        preferred_index: int,
        failed_providers: set[str],
        record_type: str,
        name: str,
    ) -> _EndpointReservation:
        """Reserve a healthy endpoint's token and pending slot together."""
        count = len(self.endpoints)
        indices = sorted(
            ((preferred_index + offset) % count for offset in range(count)),
            key=lambda index: self.endpoints[index].provider in failed_providers,
        )
        started_at = time.monotonic()
        deadline = started_at + self._admission_timeout_seconds
        with self._admission.condition:
            while (now := time.monotonic()) < deadline:
                wake_at: float | None = None
                for index in indices:
                    delay = self._admission_delay(index, now)
                    if delay == 0.0:
                        self._log_admission_wait(index, now - started_at, record_type, name)
                        return _EndpointReservation(index, self._admission.circuits[index].admit())
                    # Releases notify the condition. A token refill or the
                    # end of a cooldown also gives us a timed wakeup.
                    next_attempt = deadline if delay is None else now + delay
                    if next_attempt <= deadline:
                        wake_at = next_attempt if wake_at is None else min(wake_at, next_attempt)
                if wake_at is None:
                    break
                self._admission.condition.wait(timeout=max(0.0, wake_at - time.monotonic()))
        raise _DNSAdmissionError(f"no available DNS endpoint for {record_type} {name}")

    def _admission_delay(self, index: int, now: float) -> float | None:
        """Reserve provider capacity if the endpoint circuit permits admission."""
        delay = self._admission.circuits[index].delay(now)
        if delay == 0.0:
            return self._reserve_provider_capacity(self.endpoints[index].provider)
        return delay

    def _log_admission_wait(
        self, index: int, waited: float, record_type: str, name: str,
    ) -> None:
        """Log admission waits longer than one millisecond."""
        if waited > 0.001:
            endpoint = self.endpoints[index]
            logger.debug(
                "DNS admission waited provider=%s wait_seconds=%.6f "
                "stage=%s record_type=%s name=%s nameserver=%s",
                endpoint.provider, waited, self.stage, record_type, name,
                endpoint.address or SYSTEM_NAMESERVER,
            )

    def _reserve_provider_capacity(self, provider: str) -> float | None:
        """Reserve capacity under the admission lock, or indicate when to retry."""
        pending = self._admission.pending.get(provider)
        if pending is not None and not pending.try_acquire():
            return None
        tokens = self._admission.tokens.get(provider)
        if tokens is None or tokens.try_acquire():
            return 0.0
        if pending is not None:
            pending.release()
        # A token may refill between the two limiter calls. Retry admission
        # rather than reporting success without a reservation.
        return max(tokens.seconds_until_available(), 0.000001)

    def _sleep_before_retry(self, attempt_index: int) -> None:
        """Apply bounded retry backoff after the first failed attempt."""
        if attempt_index <= 0:
            return
        wait_seconds = self._retry_backoff_base_seconds * (2 ** (attempt_index - 1))
        time.sleep(min(wait_seconds, 2.0))

    def resolve(self, name: str, record_type: str, attempts: int) -> Any:
        """Resolve one query with provider-aware retries and truthful telemetry."""
        query_id = self._next_query_id()
        attempt_budget = max(1, int(attempts))
        last_error: Exception | None = None
        failures: list[DNSQueryAttemptFailure] = []
        failed_providers: set[str] = set()
        endpoint_index = self._select_first_endpoint_index()
        for attempt_index in range(attempt_budget):
            self._sleep_before_retry(attempt_index)
            if attempt_index:
                endpoint_index = (endpoint_index + 1) % len(self.endpoints)
            try:
                reservation = self._reserve_endpoint(
                    preferred_index=endpoint_index,
                    failed_providers=failed_providers,
                    record_type=record_type,
                    name=name,
                )
            except _DNSAdmissionError as exc:
                last_error = last_error or exc
                logger.debug(
                    "DNS admission unavailable query_id=%s stage=%s record_type=%s name=%s",
                    query_id, self.stage, record_type, name,
                )
                break
            endpoint_index = reservation.index
            log_context = DNSQueryLogContext(
                endpoint=self.endpoints[endpoint_index],
                name=name,
                record_type=record_type,
                stage=self.stage,
                attempt_index=attempt_index,
                query_id=query_id,
            )
            self._log_selected_endpoint(log_context, attempt_budget)
            try:
                answer = self._resolve_admitted(reservation, name, record_type)
                self._log_success(
                    DNSQueryLogEvent(
                        context=log_context,
                        answer=answer,
                    )
                )
                return answer
            except (
                dns.resolver.NoNameservers,
                dns.exception.Timeout,
            ) as exc:
                last_error = exc
                self._record_retry_failure(
                    log_context=log_context,
                    error=exc,
                    failed_providers=failed_providers,
                    failures=failures,
                )
                continue
        if last_error is not None:
            logger.debug(
                "DNS query retry exhausted query_id=%s stage=%s record_type=%s "
                "name=%s attempts=%d resolver_key=%s error_type=%s",
                query_id,
                self.stage,
                record_type,
                name,
                len(failures),
                self._resolver_key,
                type(last_error).__name__,
            )
            raise DNSQueryExhaustedError(
                DNSQueryExhaustedRequest(
                    name=name,
                    record_type=record_type,
                    attempts=len(failures),
                    last_error=last_error,
                    failures=failures,
                )
            ) from last_error
        raise dns.exception.Timeout(f"{record_type} lookup for {name} failed")

    def _log_selected_endpoint(self, context: DNSQueryLogContext, attempt_budget: int) -> None:
        """Log the selected endpoint before attempting the admitted query."""
        logger.debug(
            "DNS query selected endpoint query_id=%s stage=%s record_type=%s "
            "name=%s attempt=%d attempts=%d provider=%s nameserver=%s "
            "resolver_key=%s",
            context.query_id,
            context.stage,
            context.record_type,
            context.name,
            context.attempt_index + 1,
            attempt_budget,
            context.endpoint.provider,
            context.endpoint.address or SYSTEM_NAMESERVER,
            self._resolver_key,
        )

    def _record_retry_failure(
        self,
        *,
        log_context: DNSQueryLogContext,
        error: Exception,
        failed_providers: set[str],
        failures: list[DNSQueryAttemptFailure],
    ) -> None:
        """Record telemetry for one retryable DNS query failure."""
        failed_providers.add(log_context.endpoint.provider)
        self._log_retryable_failure(
            DNSQueryLogEvent(
                context=log_context,
                error=error,
            )
        )
        failures.append(
            DNSQueryAttemptFailure(
                attempt=log_context.attempt_index + 1,
                provider=log_context.endpoint.provider,
                nameserver=log_context.endpoint.address or SYSTEM_NAMESERVER,
                error_type=type(error).__name__,
            )
        )

    def _log_success(self, event: DNSQueryLogEvent) -> None:
        """Log one successful DNS query answer."""
        if not logger.isEnabledFor(logging.DEBUG):
            return
        answer_values = _answer_values(event.answer)
        logger.debug(
            "DNS query success query_id=%s stage=%s record_type=%s name=%s "
            "attempt=%d provider=%s nameserver=%s answer_count=%d "
            "answer_values=%s",
            event.query_id,
            event.stage,
            event.record_type,
            event.name,
            event.attempt_index + 1,
            event.endpoint.provider,
            event.endpoint.address or SYSTEM_NAMESERVER,
            len(answer_values),
            json.dumps(answer_values, ensure_ascii=True, separators=(",", ":")),
        )

    def _log_retryable_failure(self, event: DNSQueryLogEvent) -> None:
        """Log one retryable DNS query failure."""
        logger.debug(
            "DNS query retryable failure query_id=%s stage=%s record_type=%s name=%s "
            "attempt=%d provider=%s nameserver=%s error_type=%s",
            event.query_id,
            event.stage,
            event.record_type,
            event.name,
            event.attempt_index + 1,
            event.endpoint.provider,
            event.endpoint.address or SYSTEM_NAMESERVER,
            type(event.error).__name__ if event.error is not None else "",
        )

    def _resolve_admitted(
        self, reservation: _EndpointReservation, name: str, record_type: str,
    ) -> Any:
        endpoint = self.endpoints[reservation.index]
        responsive: bool | None = None
        try:
            answer = endpoint.resolver.resolve(name, record_type)
            responsive = True
            return answer
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            responsive = True
            raise
        except dns.exception.Timeout:
            responsive = False
            raise
        except dns.resolver.NoNameservers as exc:
            errors = exc.kwargs.get("errors", ())
            if errors and all(
                response is not None and response.rcode() == dns.rcode.REFUSED
                for *_, response in errors
            ):
                responsive = False
            raise
        finally:
            with self._admission.condition:
                pending = self._admission.pending.get(endpoint.provider)
                if pending is not None:
                    pending.release()
                self._admission.circuits[reservation.index].complete(
                    endpoint=endpoint, generation=reservation.generation,
                    name=name, responsive=responsive,
                )
                self._admission.condition.notify_all()


def _answer_values(answer: Any) -> list[str]:
    """Return stable string values for logging a DNS answer."""
    if isinstance(answer, str):
        return [answer.rstrip(".").lower()]
    try:
        values = [str(value).rstrip(".").lower() for value in answer]
    except TypeError:
        return [str(answer).rstrip(".").lower()]
    return sorted(set(values))


class DNSQueryCoordinatorRegistry:
    """Process-local registry for sharing DNS query coordinators."""

    @classmethod
    def get_or_create(
        cls,
        request: DNSCoordinatorRegistryRequest,
        *,
        coordinator_state: DNSQueryCoordinatorState | None = None,
    ) -> DNSQueryCoordinatorBase:
        """Return a shared coordinator for one normalized stage resolver profile."""
        state = coordinator_state or default_dns_query_coordinator_state()
        return state.get_or_create(request)

    @classmethod
    def provider_capacity_snapshot(
        cls,
        *,
        rate_limit_enabled: bool,
        pressure_window_seconds: float,
        coordinator_state: DNSQueryCoordinatorState | None = None,
    ) -> tuple[DNSProviderCapacitySnapshot, ...]:
        """Return shared DNS provider capacity for adaptive runtime decisions."""
        state = coordinator_state or default_dns_query_coordinator_state()
        return state.provider_capacity_snapshot(
            rate_limit_enabled=rate_limit_enabled,
            pressure_window_seconds=pressure_window_seconds,
        )
