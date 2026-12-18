"""Profile tables in real worker manifests."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from tests.support.handoff_test_support import (
    prepare_worker_handoff_path,
)
from tests.support.public_suffix_test_support import fixture_public_suffix_snapshot
from workflow_pipeline.prepare.assignment import (
    PreparedWorkerManifest,
    WorkerAssignmentPlanner,
    WorkerManifestBuildRequest,
)
from workflow_pipeline.prepare.models import (
    PreparedInputDomainPlan,
    PreparedManualRouting,
    PreparedRegistrableDomainPlan,
)
from workflow_pipeline.prepare.pipeline_config import PipelineConfigLoader
from workflow_pipeline.worker.assignment_manifest import (
    PreparedDelegationProfile,
    PreparedRuntimeMetadata,
    PrepareWorkerManifest,
    WorkerRuntimeHostResolutionProfile,
    WorkerRuntimeIpLocationProfile,
    load_prepare_worker_assignment,
    write_prepare_worker_handoff,
)
from workflow_pipeline.worker.profiles import (
    effective_delegation_profile,
    effective_host_resolution_profile,
    effective_ip_location_profile,
)
from workflow_pipeline.worker.public_suffix import current_public_suffix_snapshot

PROFILE_MODELS = {
    "delegation": PreparedDelegationProfile,
    "host_resolution": WorkerRuntimeHostResolutionProfile,
    "ip_location": WorkerRuntimeIpLocationProfile,
}


def test_worker_manifest_example_loads(project_root: Path) -> None:
    """Load the canonical assignment example through the Worker reader."""
    path = project_root / "tests/fixtures/prepare-to-worker-01.json"
    manifest = load_prepare_worker_assignment(path)

    assert manifest.worker_id == "worker-01"
    assert manifest.prepared_metadata.validated_input_domains_by_registrable_domain() == {
        "example.com": {"ads.example.com", "cdn.example.com", "example.com"},
        "example.net": {"manual.example.net"},
    }


@pytest.fixture(name="profile_values")
def fixture_profile_values(
    project_root: Path,
) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    """Provide distinct effective profile values for projection tests."""
    config = PipelineConfigLoader().load(project_root / "config/direct.yaml")
    source = config["sources"][0]
    return config, {
        "delegation": effective_delegation_profile(source),
        "host_resolution": effective_host_resolution_profile(source),
        "ip_location": effective_ip_location_profile(source),
    }


def test_projection_and_json_round_trip(
    tmp_path: Path, profile_values: tuple[dict[str, Any], dict[str, dict[str, Any]]]
) -> None:
    """Projection and JSON round-trip."""
    config, values = profile_values

    def plan(registrable_domain: str, host: dict[str, Any]) -> PreparedRegistrableDomainPlan:
        inputs = {
            name: PreparedInputDomainPlan(
                name, PreparedManualRouting(), host, values["ip_location"]
            )
            for name in (registrable_domain, "ads." + registrable_domain)
        }
        manual = f"manual.{registrable_domain}"
        inputs[manual] = PreparedInputDomainPlan(
            manual, PreparedManualRouting(manually_added=True)
        )
        return PreparedRegistrableDomainPlan(
            registrable_domain, delegation_profile=values["delegation"], input_domains=inputs
        )

    host = values["host_resolution"]
    reversed_host = {**host, "resolvers": host["resolvers"][::-1]}
    worker_plans = {
        "worker-01": {
            "example.net": plan("example.net", reversed_host),
            "example.com": plan("example.com", host),
        },
        "worker-02": {"example.org": plan("example.org", reversed_host)},
        "worker-03": {},
    }
    planner = WorkerAssignmentPlanner()

    def build(mapping):
        request = WorkerManifestBuildRequest(
            public_suffix_snapshot=current_public_suffix_snapshot(),
            config_name=config["config_name"],
            runtime=config["worker_runtime"],
            worker_ids=list(worker_plans),
            worker_registrable_domain_plans=mapping,
        )
        return planner.build_worker_manifests(request)

    workers = build(worker_plans)
    _assert_profile_table_layout(workers, tuple(values))
    assert (
        build({k: dict(reversed(tuple(v.items()))) for k, v in worker_plans.items()})
        == workers
    )
    for worker in workers:
        _assert_manifest_round_trip(tmp_path, worker.manifest, worker_plans[worker.worker_id])
    handoffs_dir = tmp_path / "handoffs"
    assert {path.name for path in handoffs_dir.iterdir()} == {
        f"prepare-to-{worker.worker_id}.json" for worker in workers
    }


def _assert_profile_table_layout(
    workers: list[PreparedWorkerManifest],
    stage_names: tuple[str, ...],
) -> None:
    first, second, empty = [
        w.manifest.prepared_metadata.model_dump(mode="json") for w in workers
    ]
    assert {k: len(v) for k, v in first["profiles"].items()} == {
        "delegation": 1,
        "host_resolution": 2,
        "ip_location": 1,
    }
    assert (
        second["profiles"]["host_resolution"]
        == first["profiles"]["host_resolution"][1:]
    )
    assert (
        first["profiles"]["host_resolution"][0]["resolvers"]
        == (first["profiles"]["host_resolution"][1]["resolvers"][::-1])
    )
    org = second["registrable_domains"]["example.org"]
    assert org["input_domains"]["example.org"]["host_resolution_profile_id"] == 0
    assert empty == {"profiles": {k: [] for k in stage_names}, "registrable_domains": {}}


def _assert_manifest_round_trip(
    tmp_path: Path,
    manifest: PrepareWorkerManifest,
    expected_registrable_domains: dict[str, PreparedRegistrableDomainPlan],
) -> None:
    path = prepare_worker_handoff_path(
        state_root=tmp_path,
        worker_id=manifest.worker_id,
    )
    assert write_prepare_worker_handoff(manifest, path) == path
    assert path.name == f"prepare-to-{manifest.worker_id}.json"
    text = path.read_text(encoding="utf-8")
    payload = json.loads(text)
    assert (
        text
        == json.dumps(
            payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        )
        + "\n"
    )
    assert set(payload) == {
        "worker_id",
        "config_name",
        "public_suffix_snapshot",
        "runtime_spec",
        "prepared_metadata",
    }
    assert payload["worker_id"] == manifest.worker_id
    assert payload["public_suffix_snapshot"] == fixture_public_suffix_snapshot()
    metadata = payload["prepared_metadata"]
    assert set(metadata) == {"profiles", "registrable_domains"}
    assert set(metadata["registrable_domains"]) == set(expected_registrable_domains)
    _assert_projected_metadata(metadata, expected_registrable_domains)
    assert load_prepare_worker_assignment(path) == manifest


def _assert_projected_metadata(
    metadata: dict[str, Any],
    expected_registrable_domains: dict[str, PreparedRegistrableDomainPlan],
) -> None:
    for registrable_domain, data in metadata["registrable_domains"].items():
        assert set(data) == {"delegation_profile_id", "input_domains"}
        expected = expected_registrable_domains[registrable_domain]
        profiles = metadata["profiles"]
        delegation = profiles["delegation"][data["delegation_profile_id"]]
        assert delegation == PreparedDelegationProfile.model_validate(
            expected.delegation_profile
        ).model_dump(mode="json")
        assert set(data["input_domains"]) == set(expected.input_domains)
        for domain, item in expected.input_domains.items():
            row = data["input_domains"][domain]
            assert row["manual_routing"] == {
                "manually_added": item.manual_routing.manually_added,
                "manually_selected_for_filtered": (
                    item.manual_routing.manually_selected_for_filtered
                ),
            }
            fields = {"manual_routing"}
            for stage in ("host_resolution", "ip_location"):
                value = getattr(item, f"{stage}_profile")
                if value is None:
                    continue
                field = f"{stage}_profile_id"
                fields.add(field)
                assert profiles[stage][row[field]] == PROFILE_MODELS[
                    stage
                ].model_validate(value).model_dump(mode="json")
            assert set(row) == fields


@pytest.mark.parametrize(
    "problem, message",
    [
        (True, "host_resolution_profile_id"),
        ("0", "host_resolution_profile_id"),
        (0.0, "host_resolution_profile_id"),
        (-1, "host_resolution_profile_id"),
        (None, "host_resolution_profile_id"),
        (1, "host_resolution_profile_id"),
        ("duplicate", "duplicate.*host_resolution"),
        ("unused", "unused.*host_resolution"),
        ("ip_only", "requires host resolution"),
        ("manual", "manual input domains cannot carry"),
        ("wrong_registrable_domain", "input domain does not match"),
        ("token", "profiles.ip_location.0.token"),
    ],
)
def test_rejects_invalid_compact_assignments(
    profile_values: tuple[dict[str, Any], dict[str, dict[str, Any]]],
    problem: object,
    message: str,
) -> None:
    """Rejects invalid compact assignments."""
    _, values = profile_values
    manual = {"manually_selected_for_filtered": False, "manually_added": False}
    item = {
        "manual_routing": manual,
        "host_resolution_profile_id": 0,
        "ip_location_profile_id": 0,
    }
    domain_work = {"delegation_profile_id": 0, "input_domains": {"example.com": item}}
    metadata = {
        "profiles": {k: [dict(v)] for k, v in values.items()},
        "registrable_domains": {"example.com": domain_work},
    }
    PreparedRuntimeMetadata.model_validate(metadata)
    hosts = metadata["profiles"]["host_resolution"]
    if problem in {"duplicate", "unused"}:
        hosts.append(dict(hosts[0]))
        if problem == "unused":
            hosts[1]["timeout"] += 1
    elif problem == "ip_only":
        del item["host_resolution_profile_id"]
    elif problem == "manual":
        manual["manually_added"] = True
    elif problem == "wrong_registrable_domain":
        domain_work["input_domains"] = {"example.org": item}
    elif problem == "token":
        metadata["profiles"]["ip_location"][0]["token"] = "fixture"
    else:
        item["host_resolution_profile_id"] = problem
    with pytest.raises(ValidationError, match=message):
        PreparedRuntimeMetadata.model_validate(metadata)


@pytest.mark.parametrize(
    "field",
    [
        "runtime_spec.runtime.stage_concurrency.adaptive",
        "prepared_metadata.profiles.delegation.0.delegation.cache_ttl_days.actionable",
        "prepared_metadata.profiles.host_resolution.0.cache_ttl_days.resolved",
        "prepared_metadata.profiles.host_resolution.0.resolvers.0.weight",
        "prepared_metadata.profiles.host_resolution.0.query_rate_limit.providers.system_resolver",
        "prepared_metadata.profiles.host_resolution.0.ecs.enabled",
    ],
)
def test_loader_rejects_missing_effective_settings(
    tmp_path: Path,
    profile_values: tuple[dict[str, Any], dict[str, dict[str, Any]]],
    field: str,
) -> None:
    """Loader rejects missing effective settings."""
    config, values = profile_values
    config["worker_runtime"]["stage_concurrency"]["adaptive"]["enabled"] = False
    values["delegation"]["delegation"]["cache_ttl_days"]["actionable"] = 11
    host = values["host_resolution"]
    host["query_rate_limit"]["providers"]["system_resolver"]["qps_per_worker"] = 41.0
    registrable_domain = "example.com"
    plan = PreparedRegistrableDomainPlan(
        registrable_domain,
        delegation_profile=values["delegation"],
        input_domains={
            registrable_domain: PreparedInputDomainPlan(
                registrable_domain, PreparedManualRouting(), host, values["ip_location"]
            )
        },
    )
    worker_id = "worker-01"
    request = WorkerManifestBuildRequest(
        public_suffix_snapshot=current_public_suffix_snapshot(),
        config_name=config["config_name"],
        runtime=config["worker_runtime"],
        worker_ids=[worker_id],
        worker_registrable_domain_plans={worker_id: {registrable_domain: plan}},
    )
    prepared = WorkerAssignmentPlanner().build_worker_manifests(request)[0].manifest
    path = write_prepare_worker_handoff(
        prepared, prepare_worker_handoff_path(state_root=tmp_path, worker_id=prepared.worker_id)
    )
    assert json.loads(path.read_bytes())["runtime_spec"] == {
        "runtime": config["worker_runtime"]
    }
    assert load_prepare_worker_assignment(path) == prepared

    _remove_manifest_field(path, field)

    with pytest.raises(ValueError, match=rf"{re.escape(field)}: field is required"):
        load_prepare_worker_assignment(path)


def _remove_manifest_field(path: Path, field: str) -> None:
    payload = json.loads(path.read_text(encoding="utf-8"))
    parent = payload
    *parts, key = field.split(".")
    for part in parts:
        parent = parent[int(part)] if isinstance(parent, list) else parent[part]
    del parent[key]
    path.write_text(json.dumps(payload), encoding="utf-8")
