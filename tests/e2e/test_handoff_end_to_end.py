"""Exercise the Prepare, Worker, and Aggregate handoff end to end."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import sqlite3
import subprocess
import sys
import zipfile
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import pytest

from tests.support import PROJECT_ROOT
from tests.support.handoff_test_support import (
    BATCH,
    WORKER,
    prepare_and_restore,
)
from tests.support.worker_result_support import actionable_root_row
from workflow_pipeline.aggregate.review import REVIEW_OUTPUT_COLUMNS
from workflow_pipeline.aggregate.output_merge import AggregateOutputMerger
from workflow_pipeline.aggregate.runner import AggregateBatchRunner, AggregateRunnerServices
from workflow_pipeline.pipeline_run import artifact_correlation
from workflow_pipeline.pipeline_run.artifact_correlation import GitHubActionsAPI
from workflow_pipeline.pipeline_run.commands import main as pipeline_main
from workflow_pipeline.pipeline_run.handoff_io import (
    read_strict_json,
    write_compact_json,
)
from workflow_pipeline.pipeline_run.handoffs import (
    HandoffRequest,
    restore_handoff,
    stage_handoff,
)
from workflow_pipeline.pipeline_run.paths import PathLayout
from workflow_pipeline.pipeline_run.route_codes import ROUTE_REASON_TEXT, RouteCode
from workflow_pipeline.prepare.prepare_to_aggregate_manifest import (
    prepare_aggregate_handoff_path,
)
from workflow_pipeline.prepare.prepare_to_worker_manifest import (
    load_prepare_worker_manifest_for_worker,
    prepare_worker_handoff_path,
)
from workflow_pipeline.worker.cache.repository import (
    CacheRepository,
    snapshot_worker_cache,
)
from workflow_pipeline.worker.paths import worker_cache_path, worker_log_path
from workflow_pipeline.worker.worker_to_aggregate_manifest import (
    WorkerAggregateManifest,
    load_worker_aggregate_manifest,
    worker_aggregate_handoff_path,
    write_worker_aggregate_manifest,
)


def _domain_results_fixture() -> dict[str, list[dict]]:
    """Return closed worker result rows for the prepared input-domain set."""
    return {
        "registrable_domain_results": [
            actionable_root_row(),
            {
                "registrable_domain": "example.net",
                "disposition": "unactionable",
                "delegation_result": {
                    "domain": "example.net",
                    "dns": {
                        "ns_records_exist": False,
                        "ns_nodata": False,
                        "ns_nxdomain": True,
                        "ns_retry_exhausted": False,
                        "ns_lookup_error": False,
                    },
                    "soa": {
                        "soa_exists": False,
                        "soa_absent": True,
                        "soa_retry_exhausted": False,
                        "soa_source": "",
                    },
                    "no_nameservers": False,
                    "nameservers": [],
                    "from_cache": False,
                },
            },
        ],
        "input_domain_results": [
            {
                "input_domain": "ads.example.com",
                "registrable_domain": "example.com",
                "route": "review",
                "route_code": "host_resolution_to_review_nxdomain",
                "route_reason": "host resolution returned NXDOMAIN",
                "host_resolution_results": [
                    {
                        "host": "ads.example.com",
                        "dns": {
                            "a_exists": False,
                            "a_nodata": False,
                            "a_nxdomain": True,
                            "a_timeout": False,
                            "a_servfail": False,
                        },
                        "addresses": {
                            "canonical_name": None,
                            "ipv4_addresses": [],
                            "ipv6_addresses": [],
                        },
                        "from_cache": False,
                        "detail": "",
                    }
                ],
                "ip_location_results": [],
                "ip_location_policy": None,
            },
            {
                "input_domain": "bad.example.net",
                "registrable_domain": "example.net",
                "route": "unactionable",
                "route_code": "delegation_to_unactionable_ns_nxdomain_soa_absent",
                "route_reason": (
                    "delegation NS query returned NXDOMAIN and SOA was absent"
                ),
                "host_resolution_results": [],
                "ip_location_results": [],
                "ip_location_policy": None,
            },
        ],
    }


def _finish_worker(
    tmp_path: Path, *, results: dict[str, list[dict]] | None = None
) -> None:
    """Create deterministic worker outputs and finalize the handoff."""
    results = results if results is not None else _domain_results_fixture()
    worker_root = tmp_path / "worker"
    manifest = load_prepare_worker_manifest_for_worker(
        batch_id=BATCH, worker_id=WORKER, state_root=worker_root,
    )
    assert set(manifest.prepared_metadata.delegation_roots) == {"example.com", "example.net"}
    log = worker_log_path(worker_root, batch_id=BATCH, worker_id=WORKER)
    log.parent.mkdir(parents=True)
    log.write_text("worker fixture log\n")
    cache_path = worker_cache_path(worker_root, batch_id=BATCH, worker_id=WORKER)
    cache = CacheRepository.load(cache_path)
    cache.close()
    with closing(sqlite3.connect(cache_path)) as db:
        db.execute(
            "INSERT INTO delegation_history VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "example.net",
                "fixture",
                0,
                1,
                0,
                0,
                0,
                0,
                0,
                0,
                1,
                "[]",
                "2026-11-22T00:00:00Z",
                "2026-11-23T00:00:00Z",
            ),
        )
        db.commit()
    snapshot = snapshot_worker_cache(cache_path)
    assert snapshot is not None
    write_worker_aggregate_manifest(
        WorkerAggregateManifest(
            batch_id=BATCH, worker_id=WORKER, conclusion="success", cache=snapshot, **results,
        ),
        state_root=worker_root,
    )


def test_missing_prepare_worker_manifest_fails_closed(tmp_path: Path) -> None:
    result = subprocess.run(
        [sys.executable, str(PROJECT_ROOT / "src/pipeline_run.py"), "worker",
         "--state-root", str(tmp_path), "--batch-id", BATCH, "--worker-id", WORKER],
        cwd=PROJECT_ROOT, capture_output=True, text=True, check=False,
    )
    assert result.returncode == 1
    assert json.loads(result.stdout)["overall_conclusion"] == "failure"
    manifest = load_worker_aggregate_manifest(
        worker_aggregate_handoff_path(batch_id=BATCH, worker_id=WORKER, state_root=tmp_path),
        batch_id=BATCH, worker_id=WORKER,
    )
    assert manifest.conclusion == "failure"
    assert "prepare worker configuration is missing" in manifest.failure_reason


@pytest.fixture
def prepared_pipeline(tmp_path: Path) -> Path:
    prepare_and_restore(tmp_path)
    return tmp_path


def _archive_worker_bundle(worker_bundle: Path) -> bytes:
    """Build the exact staged archive bytes."""
    memory = io.BytesIO()
    with zipfile.ZipFile(memory, "w") as archive:
        for path in sorted(worker_bundle.rglob("*")):
            if path.is_file():
                archive.write(path, path.relative_to(worker_bundle).as_posix())
    payload = memory.getvalue()

    return payload


class LocalAPI(GitHubActionsAPI):
    """Provide local exact-ID Actions responses."""

    def __init__(self, payload: bytes) -> None:
        super().__init__("https://api.github.com", "owner/repo", "fixture-token")
        self.payload = payload

    def latest_jobs(self, run_id: str) -> list[dict]:
        assert run_id == "123"
        return [
            {
                "name": f"batch / Run workers ({WORKER})",
                "id": 10,
                "status": "completed",
                "conclusion": "success",
                "steps": [
                    {
                        "name": "Upload worker bundle",
                        "status": "completed",
                        "conclusion": "success",
                        "number": 4,
                    },
                    {
                        "name": "Record worker artifact receipt",
                        "status": "completed",
                        "conclusion": "success",
                        "number": 5,
                    },
                ],
            }
        ]

    def step_log(self, job_id: int, number: int) -> bytes:
        assert (job_id, number) == (10, 5)
        return f"2026-11-22T00:00:00.000Z ARTIFACT_RECEIPT 123 {BATCH} {WORKER} 456\n".encode()

    def metadata(self, artifact_id: int) -> dict:
        assert artifact_id == 456
        return {
            "id": 456,
            "name": f"worker-to-aggregate_{WORKER}_{BATCH}-attempt-1",
            "expired": False,
            "workflow_run": {"id": 123},
            "digest": "sha256:" + hashlib.sha256(self.payload).hexdigest(),
        }

    def artifact_zip(self, artifact_id: int) -> bytes:
        assert artifact_id == 456
        return self.payload


def _correlate_and_restore(tmp_path: Path) -> None:
    """Stage a worker bundle and restore the correlated archive."""
    worker_root = tmp_path / "worker"
    aggregate_root = tmp_path / "aggregate"
    worker_bundle = tmp_path / "worker-bundle"
    worker_request = HandoffRequest("worker-aggregate", BATCH, worker_id=WORKER)
    stage_handoff(
        state_root=worker_root, destination=worker_bundle, request=worker_request
    )
    relative = worker_aggregate_handoff_path(batch_id=BATCH, worker_id=WORKER, state_root=Path("."))
    assert {path.relative_to(worker_bundle) for path in worker_bundle.rglob("*") if path.is_file()} == {relative}
    payload = _archive_worker_bundle(worker_bundle)

    downloads = tmp_path / "downloads"
    with (
        patch.object(artifact_correlation, "GitHubActionsAPI", return_value=LocalAPI(payload)),
        patch.dict("os.environ", {"GH_TOKEN": "fixture-token"}),
    ):
        assert pipeline_main(
            [
                "collect-worker-results",
                "--api-url", "https://api.github.com",
                "--repository", "owner/repo",
                "--run-id", "123",
                "--batch-id", BATCH,
                "--worker-ids-json", json.dumps([WORKER]),
                "--destination", str(downloads),
            ]
        ) == 0
    restored_bundle = downloads / f"worker-to-aggregate_{WORKER}_{BATCH}"
    assert (restored_bundle / relative).read_bytes() == (worker_bundle / relative).read_bytes()
    restore_handoff(
        state_root=aggregate_root, source=restored_bundle, request=worker_request
    )


def _assert_aggregate(tmp_path: Path) -> None:
    """Run aggregation and verify published data, logs, and cache."""
    aggregate_root = tmp_path / "aggregate"
    readiness_result = subprocess.run(
        [
            sys.executable,
            str(PROJECT_ROOT / "src/pipeline_run.py"),
            "validate-aggregate",
            "--state-root",
            str(aggregate_root),
            "--batch-id",
            BATCH,
        ],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert readiness_result.returncode == 0, readiness_result.stderr
    readiness = json.loads(readiness_result.stdout)
    assert set(readiness) == {"state", "batch_id", "worker_ids"}
    assert (readiness["state"], readiness["batch_id"], readiness["worker_ids"]) == (
        "ready_success",
        BATCH,
        [WORKER],
    )
    outcome = AggregateBatchRunner().run(batch_id=BATCH, state_root=aggregate_root)
    assert outcome["state"] == "aggregated"
    assert outcome["cache_merge_summary"]["merged_cache_count"] == 1
    publish_root = PathLayout(aggregate_root).output.publish_worktree_root()
    assert (publish_root / "output/filtered/block.txt").read_bytes() == b"co.uk\n"
    assert (
        publish_root / "output/unactionable/block.txt"
    ).read_bytes() == b"bad.example.net\n"
    assert (publish_root / "output/filtered/block_easylist.txt").read_bytes() == (
        b"||co.uk^\n/example.*/\n"
    )
    expected_review = io.StringIO(newline="")
    review = csv.writer(expected_review, quoting=csv.QUOTE_ALL)
    review.writerow(REVIEW_OUTPUT_COLUMNS)
    review.writerow(
        (
            "ads.example.com",
            "example.com",
            RouteCode.HOST_RESOLUTION_TO_REVIEW_NXDOMAIN.value,
            ROUTE_REASON_TEXT[RouteCode.HOST_RESOLUTION_TO_REVIEW_NXDOMAIN],
            "ns_records_exist",
            "ns_records_exist",
            "nxdomain",
            "host resolution returned NXDOMAIN",
            "skipped",
            "skipped",
            "skipped",
            "skipped",
            "",
        )
    )
    assert (publish_root / "output/review/block.csv").read_bytes() == (
        expected_review.getvalue().encode("utf-8")
    )
    audit = (aggregate_root / outcome["final_debug_paths"]["raw_audit"]).read_text(
        encoding="utf-8"
    )
    audit_rows = [json.loads(line) for line in audit.splitlines()]
    worker_results = _domain_results_fixture()
    expected_audit_rows = [
        *worker_results["registrable_domain_results"],
        *worker_results["input_domain_results"],
    ]
    assert len(audit_rows) == len(expected_audit_rows)
    assert {
        json.dumps(row, sort_keys=True, separators=(",", ":")) for row in audit_rows
    } == {
        json.dumps(row, sort_keys=True, separators=(",", ":"))
        for row in expected_audit_rows
    }
    assert set(outcome["final_debug_paths"]) == {"raw_audit"}
    with closing(
        sqlite3.connect(aggregate_root / outcome["final_state_paths"]["cache"])
    ) as db:
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert db.execute("SELECT domain FROM delegation_history").fetchall() == [
            ("example.net",)
        ]


def test_local_handoffs_reach_aggregate_success(prepared_pipeline: Path) -> None:
    """Exercise all three handoff directions through aggregate success."""
    _finish_worker(prepared_pipeline)
    _correlate_and_restore(prepared_pipeline)
    _assert_worker_results_without_input_manifest(prepared_pipeline / "aggregate")
    _assert_aggregate(prepared_pipeline)


def test_duplicate_final_output_still_merges_cache(prepared_pipeline: Path) -> None:
    """Keep the cache and failed marker when final rendering detects a duplicate."""
    _finish_worker(prepared_pipeline)
    _correlate_and_restore(prepared_pipeline)

    class DuplicateAuditMerger(AggregateOutputMerger):
        def merge_audit_payloads(self, source_payloads, target_path):
            sections = list(source_payloads)
            _, rows = sections[0]
            super().merge_audit_payloads([*sections, ("duplicate", [next(iter(rows))])], target_path)

    root = prepared_pipeline / "aggregate"
    runner = AggregateBatchRunner(
        AggregateRunnerServices(output_merger=DuplicateAuditMerger())
    )
    outcome = runner.run(batch_id=BATCH, state_root=root)

    assert outcome["state"] == "failed"
    assert outcome["duplicate_output"]["output_kind"] == "aggregate_audit_row"
    assert outcome["cache_merge_summary"]["merged_cache_count"] == 1
    state = PathLayout(root).workflow_state
    marker = state.aggregate_failed_marker_path(batch_id=BATCH)
    assert json.loads(marker.read_bytes())["duplicate_output"] == outcome["duplicate_output"]
    with closing(sqlite3.connect(state.runtime_cache_path())) as db:
        assert db.execute("SELECT domain FROM delegation_history").fetchall() == [
            ("example.net",)
        ]


def _assert_worker_results_without_input_manifest(aggregate_root: Path) -> None:
    """Aggregate consumes worker results without restoring worker assignments."""
    assert not prepare_worker_handoff_path(batch_id=BATCH, worker_id=WORKER, state_root=aggregate_root).exists()
    manifest = load_worker_aggregate_manifest(
        worker_aggregate_handoff_path(batch_id=BATCH, worker_id=WORKER, state_root=aggregate_root),
        batch_id=BATCH, worker_id=WORKER,
    )
    assert manifest.conclusion == "success"
    assert [row.input_domain for row in manifest.input_domain_results] == [
        "ads.example.com",
        "bad.example.net",
    ]


def test_aggregate_rejects_overlapping_publish_destinations(prepared_pipeline: Path) -> None:
    """Restored output settings must preserve the config's unique destinations."""
    _finish_worker(prepared_pipeline)
    _correlate_and_restore(prepared_pipeline)
    aggregate_root = prepared_pipeline / "aggregate"
    layout = PathLayout(aggregate_root)
    config_path = prepare_aggregate_handoff_path(batch_id=BATCH, state_root=aggregate_root)
    payload = read_strict_json(config_path)
    payload["output"]["review"] = payload["output"]["filtered"][0]["path"]
    write_compact_json(config_path, payload)

    with pytest.raises(ValueError, match="output paths must be unique"):
        AggregateBatchRunner().run(batch_id=BATCH, state_root=aggregate_root)

    assert not layout.output.publish_worktree_root().exists()


def test_worker_ip_evidence_with_unicode_line_separator_survives_restore(
    tmp_path: Path,
) -> None:
    """Worker IP evidence with unicode line separator survives restore."""
    prepare_and_restore(tmp_path)
    results = _domain_results_fixture()
    reviewed_domain = results["input_domain_results"][0]
    code = RouteCode.IP_LOCATION_TO_REVIEW_POLICY_REJECTED
    reviewed_domain.update(route_code=code.value, route_reason=ROUTE_REASON_TEXT[code])
    host_resolution = reviewed_domain["host_resolution_results"][0]
    host_resolution["dns"].update(a_exists=True, a_nxdomain=False)
    address = "192.0.2.5"
    host_resolution["addresses"]["ipv4_addresses"] = [address]
    region = "North\u2028District"
    reviewed_domain["ip_location_results"] = [
        {
            "ip": address,
            "provider": "geojs",
            "country_code": "US",
            "region_code": "",
            "region_name": region,
            "status": "ok",
            "failure_reason": "",
        }
    ]
    reviewed_domain["ip_location_policy"] = {
        "status": "rejected",
        "reason": "fixture policy rejection",
        "matched_ips": [],
        "rejected_ips": [address],
    }
    _finish_worker(tmp_path, results=results)
    _correlate_and_restore(tmp_path)
    aggregate_root = tmp_path / "aggregate"

    outcome = AggregateBatchRunner().run(batch_id=BATCH, state_root=aggregate_root)

    assert outcome["state"] == "aggregated"
    audit_path = aggregate_root / outcome["final_debug_paths"]["raw_audit"]
    with audit_path.open(encoding="utf-8") as audit:
        rows = [json.loads(line) for line in audit]
    result = next(row for row in rows if row.get("input_domain") == "ads.example.com")
    assert result["ip_location_results"][0]["region_name"] == region
