"""Regression tests for stage ownership and Worker implementation boundaries."""

import ast
import asyncio
import dataclasses
import json
from importlib.util import resolve_name
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import pytest

from tests.support.public_suffix_test_support import fixture_public_suffix_snapshot
from tests.support.runtime_stage_support import (
    actionable_delegation,
    validated_worker_assignment,
)
from workflow_pipeline.worker.assignment_manifest import load_prepare_worker_assignment
from workflow_pipeline.worker import routing
from workflow_pipeline.worker.cache.service import WorkerCacheBundle
from workflow_pipeline.worker.config import WorkerRuntimeConfig, WorkerSourceSettings
from workflow_pipeline.worker.delegation.lookup import DelegationResult
from workflow_pipeline.worker.dns_query import lookup as dns_lookup
from workflow_pipeline.worker.dns_query.endpoints import DNSEndpoint
from workflow_pipeline.worker.dns_query.query_coordinator import DNSQueryCoordinatorState
from workflow_pipeline.worker.host_resolution.lookup import HostResolutionResult
from workflow_pipeline.worker.outcomes import DELEGATION_TO_HOST_RESOLUTION_NS_NODATA
from workflow_pipeline.worker.profiles import (
    effective_delegation_profile,
    effective_host_resolution_profile,
)
from workflow_pipeline.worker.runtime import lookup_services
from workflow_pipeline.worker.runtime.config_validation import validate_worker_runtime_payload
from workflow_pipeline.worker.runtime.contracts import (
    AssignedDomain,
    ParsedInputDomain,
    RegistrableDomainResult,
    RuntimeItemPosition,
)
from workflow_pipeline.worker.runtime.dns_factory import RuntimeDNSCheckerFactory
from workflow_pipeline.worker.runtime.executor import PipelineExecutor
from workflow_pipeline.worker.runtime.result_collector import WorkerResultCollector
from workflow_pipeline.worker.runtime.results import CompletedResultRequest, build_completed_result


def _runtime_payload(cache_path: Path) -> dict[str, Any]:
    return {
        "config_name": "fixture",
        "cache": {"cache_file": str(cache_path)},
        "runtime": WorkerRuntimeConfig().model_dump(mode="json"),
    }


def test_worker_rejects_nonpositive_stage_minimum_in_assignment(tmp_path: Path) -> None:
    """Verify worker rejects nonpositive stage minimum in assignment."""
    runtime = _runtime_payload(tmp_path / "cache.sqlite")["runtime"]
    runtime["stage_concurrency"]["minimums"]["ip_location"] = 0
    path = tmp_path / "prepare-to-worker-01.json"
    path.write_text(json.dumps({
        "worker_id": "worker-01",
        "config_name": "fixture",
        "public_suffix_snapshot": fixture_public_suffix_snapshot(),
        "runtime_spec": {"runtime": runtime},
        "prepared_metadata": validated_worker_assignment({}).model_dump(mode="json"),
    }), encoding="utf-8")

    with pytest.raises(ValueError, match=r"minimums\.ip_location"):
        load_prepare_worker_assignment(path)


def test_direct_runtime_rejects_nonpositive_stage_minimum(tmp_path: Path) -> None:
    """Verify direct runtime rejects nonpositive stage minimum."""
    payload = _runtime_payload(tmp_path / "cache.sqlite")
    payload["runtime"]["stage_concurrency"]["minimums"]["ip_location"] = 0
    with pytest.raises(ValueError, match=r"minimums\.ip_location"):
        validate_worker_runtime_payload(payload)


@pytest.mark.parametrize("stage", ["delegation", "host_resolution"])
def test_lookup_registers_only_its_own_dns_stage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stage: str
) -> None:
    """Verify lookup registers only its own DNS stage."""
    def endpoint(*, nameserver, weight, **_):
        return DNSEndpoint("system_resolver", nameserver, object(), weight)

    monkeypatch.setattr(dns_lookup, "build_dns_endpoint", endpoint)
    dns_state = DNSQueryCoordinatorState()
    runtime = PipelineExecutor(
        _runtime_payload(tmp_path / "cache.sqlite"),
        prepared_metadata=validated_worker_assignment({}),
        dns_coordinator_state=dns_state,
    )
    settings = WorkerSourceSettings().effective_payload(source_id="fixture")
    try:
        if stage == "delegation":
            monkeypatch.setattr(
                lookup_services, "lookup_delegation_async",
                AsyncMock(return_value=actionable_delegation()),
            )
            asyncio.run(runtime.lookup_delegation(
                effective_delegation_profile(settings), "example.com"
            ))
        else:
            monkeypatch.setattr(
                lookup_services, "lookup_host_resolution_async",
                AsyncMock(return_value=HostResolutionResult("example.com")),
            )
            asyncio.run(runtime.lookup_host_resolution(ParsedInputDomain(
                entry=AssignedDomain("example.com", "example.com"),
                position=RuntimeItemPosition(0, 1),
                host_resolution_profile=effective_host_resolution_profile(settings),
            )))
        registered = dns_state.coordinators.values()
        assert {coordinator.stage for coordinator in registered} == {stage}
    finally:
        runtime.close()


def test_worker_handoff_projects_only_declared_evidence_fields() -> None:
    """Verify worker handoff projects only declared evidence fields."""
    @dataclasses.dataclass(frozen=True)
    class InstrumentedDelegationResult(DelegationResult):
        """Attach runtime-only evidence to exercise result projection."""
        diagnostic: str = "internal only"

    observed = actionable_delegation()
    evidence = InstrumentedDelegationResult(**{
        field.name: getattr(observed, field.name) for field in dataclasses.fields(observed)
    })
    collector = WorkerResultCollector(
        assignment=validated_worker_assignment({"example.com": {"example.com"}})
    )
    collector.add_registrable_domain_result(
        RegistrableDomainResult("example.com", "actionable", evidence)
    )
    collector.add(build_completed_result(CompletedResultRequest(
        entry=AssignedDomain("example.com", "example.com"),
        route_transition=routing.HostResolutionRoutingPolicy().skipped(),
    )))
    domain_result = collector.finish().registrable_domain_results[0]
    assert domain_result.delegation_result.to_evidence() == observed
    assert "diagnostic" not in domain_result.delegation_result.model_dump()


def test_delegation_actionability_tracks_the_routing_decision(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify delegation actionability tracks the routing decision."""
    result = actionable_delegation()
    monkeypatch.setattr(routing, "_DELEGATION_STAGE_ROUTE_CODES", {
        "ns_nodata": DELEGATION_TO_HOST_RESOLUTION_NS_NODATA,
    })

    assert isinstance(
        routing.DelegationRoutingPolicy().for_result(result), routing.TerminalRouteTransition
    )
    assert not result.actionable


def test_delegation_cache_write_uses_the_named_writer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify delegation cache write uses the named writer."""
    bundle = WorkerCacheBundle.for_path(tmp_path / "cache.sqlite")
    delegation_enqueue = AsyncMock()
    host_enqueue = AsyncMock()
    monkeypatch.setattr(bundle.delegation_writer, "enqueue", delegation_enqueue)
    monkeypatch.setattr(bundle.host_resolution_writer, "enqueue", host_enqueue)
    monkeypatch.setattr(
        WorkerCacheBundle, "writers",
        property(lambda cache: (cache.host_resolution_writer, cache.delegation_writer)),
    )
    cache = lookup_services.RuntimeCacheResources(bundle)
    monkeypatch.setattr(
        dns_lookup, "build_dns_endpoint",
        lambda *, nameserver, weight, **_: DNSEndpoint(
            "system_resolver", nameserver, object(), weight
        ),
    )
    settings = WorkerSourceSettings().effective_payload(source_id="fixture")
    checker = RuntimeDNSCheckerFactory().build_delegation(effective_delegation_profile(settings))
    monkeypatch.setattr(
        lookup_services, "lookup_delegation_async",
        AsyncMock(return_value=actionable_delegation()),
    )
    service = lookup_services.RuntimeDNSCacheLookupService(
        cache_resources=cache,
        delegation_executor=None,
        host_resolution_executor=None,
        busy_state=lookup_services.BusyStateRecorder(),
    )
    asyncio.run(service.lookup_delegation_once(
        checker=checker,
        registrable_domain="example.com",
        resolver_key="system",
        cache_ttl_days={"actionable": 7, "unactionable": 1},
    ))
    delegation_enqueue.assert_awaited_once()
    host_enqueue.assert_not_awaited()


def _import_targets(node: ast.AST, package: str) -> list[str]:
    if isinstance(node, ast.Import):
        return [alias.name for alias in node.names]
    if isinstance(node, ast.ImportFrom):
        module = resolve_name("." * node.level + (node.module or ""), package)
        if module == "workflow_pipeline":
            return [f"{module}.{alias.name}" for alias in node.names]
        return [module]
    return []


def test_stage_source_dependencies_follow_the_handoff_direction(
    project_root: Path,
) -> None:
    """Verify stage source dependencies follow the handoff direction."""
    allowed = {
        "pipeline_run": {"prepare", "worker", "aggregate", "shared"},
        "aggregate": {"prepare", "worker", "shared"},
        "prepare": {"worker", "shared"},
        "worker": {"shared"},
        "shared": set(),
    }
    package = project_root / "src" / "workflow_pipeline"
    violations = []
    for path in sorted(package.rglob("*.py")):
        relative = path.relative_to(package)
        owner = relative.parts[0] if len(relative.parts) > 1 else "shared"
        containing_package = ".".join(("workflow_pipeline", *relative.parent.parts))
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(node, (ast.Import, ast.ImportFrom)):
                continue
            for imported in _import_targets(node, containing_package):
                if not imported.startswith("workflow_pipeline."):
                    continue
                target = imported.split(".")[1]
                target = target if target in allowed else "shared"
                if target != owner and target not in allowed[owner]:
                    violations.append(f"{relative}:{node.lineno} {owner} -> {target}")
    assert not violations, "\n".join(violations)
