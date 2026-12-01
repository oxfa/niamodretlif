"""Exercise the Prepare, Worker, and Aggregate handoff end to end."""

from __future__ import annotations

import csv
import io
import json
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path

import pytest

from tests.support import PROJECT_ROOT
from tests.support.handoff_test_support import (
    WORKER,
    aggregate_fixture,
    prepare_and_download,
    prepare_aggregate_handoff_path,
    prepare_worker_handoff_path,
    simulate_handoff_download,
    worker_aggregate_handoff_path,
    worker_cache_path,
)
from tests.support.worker_result_support import actionable_root_row
from workflow_pipeline.aggregate.review import REVIEW_OUTPUT_COLUMNS
from workflow_pipeline.aggregate.output_merge import AggregateOutputMerger
from workflow_pipeline.aggregate.runner import AggregateBatchRunner, AggregateRunnerServices
from workflow_pipeline.pipeline_run import commands
from workflow_pipeline.prepare.prepare_to_worker_manifest import load_prepare_worker_manifest
from workflow_pipeline.worker.cache.repository import (
    CacheRepository,
    snapshot_worker_cache,
)
from workflow_pipeline.worker.worker_to_aggregate_manifest import (
    WorkerAggregateManifest,
    load_worker_aggregate_manifest,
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
    manifest = load_prepare_worker_manifest(
        prepare_worker_handoff_path(worker_id=WORKER, state_root=worker_root),
    )
    assert set(manifest.prepared_metadata.delegation_roots) == {"example.com", "example.net"}
    log = worker_root / f"{WORKER}.log"
    log.write_text("worker fixture log\n")
    cache_path = worker_cache_path(worker_root, worker_id=WORKER)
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
            worker_id=WORKER, conclusion="success", cache=snapshot, **results,
        ),
        worker_aggregate_handoff_path(state_root=worker_root, worker_id=WORKER),
    )


def test_missing_prepare_worker_manifest_fails_closed(tmp_path: Path) -> None:
    result_path = tmp_path / "outbox" / "terminal.json"
    result = subprocess.run(
        [
            sys.executable, str(PROJECT_ROOT / "src/pipeline_run.py"), "worker",
            "--prepare-to-worker-handoff", str(tmp_path / "inbox" / "missing.json"),
            "--worker-to-aggregate-handoff", str(result_path),
            "--worker-cache", str(tmp_path / "scratch" / "worker.sqlite3"),
        ],
        cwd=PROJECT_ROOT, capture_output=True, text=True, check=False,
    )
    assert result.returncode == 1
    outcome = json.loads(result.stdout)
    assert outcome["overall_conclusion"] == "failure"
    assert "prepare worker configuration is missing" in outcome["error_reason"]
    assert outcome["handoff_path"] is None
    assert outcome["handoff_recording_error"] is None
    assert not result_path.exists()


@pytest.fixture
def prepared_pipeline(tmp_path: Path) -> Path:
    prepare_and_download(tmp_path)
    return tmp_path


def _download_worker_result(tmp_path: Path) -> None:
    """Simulate the official download of the Worker result directly into Aggregate's batch."""
    upload = worker_aggregate_handoff_path(
        state_root=tmp_path / "worker", worker_id=WORKER,
    )
    target = worker_aggregate_handoff_path(
        state_root=tmp_path / "aggregate", worker_id=WORKER,
    )
    assert simulate_handoff_download(upload, target.parent) == target
    assert target.read_bytes() == upload.read_bytes()


def _assert_aggregate(tmp_path: Path) -> None:
    """Run aggregation and verify published data and merged cache."""
    aggregate_root = tmp_path / "aggregate"
    publish_root = tmp_path / "rendered results"
    original_handoff = prepare_aggregate_handoff_path(state_root=aggregate_root)
    prepare_handoff = original_handoff.rename(aggregate_root / "prepared.json")
    cache = aggregate_root / "persisted cache" / "aggregate.sqlite3"
    aggregate_result = subprocess.run(
        [
            sys.executable,
            str(PROJECT_ROOT / "src/pipeline_run.py"),
            "aggregate",
            "--prepare-to-aggregate-handoff", str(prepare_handoff),
            "--worker-handoffs-dir", str(original_handoff.parent),
            "--merged-worker-cache-path", str(cache),
            "--publish-output-dir",
            publish_root.name,
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert aggregate_result.returncode == 0, aggregate_result.stderr
    outcome = json.loads(aggregate_result.stdout)
    assert outcome["state"] == "aggregated"
    assert outcome["cache_merge_summary"]["merged_cache_count"] == 1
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
            "host_resolution_to_review_nxdomain",
            "host resolution returned NXDOMAIN",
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
    assert outcome["final_state_paths"] == {
        "cache": str(cache),
    }
    assert prepare_handoff.is_file()
    with closing(sqlite3.connect(cache)) as db:
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert db.execute("SELECT domain FROM delegation_history").fetchall() == [
            ("example.net",)
        ]


def test_local_handoffs_reach_aggregate_success(prepared_pipeline: Path) -> None:
    """Exercise all three handoff directions through aggregate success."""
    _finish_worker(prepared_pipeline)
    _download_worker_result(prepared_pipeline)
    _assert_worker_results_without_input_manifest(prepared_pipeline / "aggregate")
    _assert_aggregate(prepared_pipeline)


def test_duplicate_final_output_still_merges_cache(
    prepared_pipeline: Path, monkeypatch, capsys,
) -> None:
    """Report duplicate output through the CLI and retain the merged cache."""
    _finish_worker(prepared_pipeline)
    _download_worker_result(prepared_pipeline)

    class DuplicateResultMerger(AggregateOutputMerger):
        def validate_unique_result_rows(self, source_payloads):
            sections = list(source_payloads)
            _, rows = sections[0]
            super().validate_unique_result_rows([*sections, ("duplicate", [next(iter(rows))])])

    root = prepared_pipeline / "aggregate"
    runner = AggregateBatchRunner(
        AggregateRunnerServices(output_merger=DuplicateResultMerger())
    )
    monkeypatch.setattr(commands, "AggregateBatchRunner", lambda: runner)
    cache = prepared_pipeline / "cache/merged.sqlite3"
    handoff = prepare_aggregate_handoff_path(state_root=root)
    status = commands.main([
        "aggregate",
        "--prepare-to-aggregate-handoff", str(handoff),
        "--worker-handoffs-dir", str(handoff.parent),
        "--publish-output-dir", str(prepared_pipeline / "rendered"),
        "--merged-worker-cache-path", str(cache),
    ])

    assert status == 1
    report = capsys.readouterr()
    outcome = json.loads(report.out)
    assert outcome["state"] == "failed"
    assert "Aggregate duplicate invariant" in report.err
    duplicate = outcome["duplicate_output"]
    assert duplicate["output_kind"] == "aggregate_result_row"
    assert duplicate["context"]["first_source"] == WORKER
    assert duplicate["context"]["duplicate_source"] == "duplicate"
    assert outcome["cache_merge_summary"]["merged_cache_count"] == 1
    with closing(sqlite3.connect(cache)) as db:
        assert db.execute("SELECT domain FROM delegation_history").fetchall() == [
            ("example.net",)
        ]


def _assert_worker_results_without_input_manifest(aggregate_root: Path) -> None:
    """Aggregate consumes worker results without restoring worker assignments."""
    assert not prepare_worker_handoff_path(worker_id=WORKER, state_root=aggregate_root).exists()
    manifest = load_worker_aggregate_manifest(
        worker_aggregate_handoff_path(worker_id=WORKER, state_root=aggregate_root),
        worker_id=WORKER,
    )
    assert manifest.conclusion == "success"
    assert [row.input_domain for row in manifest.input_domain_results] == [
        "ads.example.com",
        "bad.example.net",
    ]
    payload = manifest.model_dump(mode="json")
    for field, expected_rows in _domain_results_fixture().items():
        assert payload[field] == expected_rows


def test_aggregate_rejects_overlapping_publish_destinations(prepared_pipeline: Path) -> None:
    """Restored output settings must preserve the config's unique destinations."""
    _finish_worker(prepared_pipeline)
    _download_worker_result(prepared_pipeline)
    aggregate_root = prepared_pipeline / "aggregate"
    config_path = prepare_aggregate_handoff_path(state_root=aggregate_root)
    payload = json.loads(config_path.read_text(encoding="utf-8"))
    payload["output"]["review"] = payload["output"]["filtered"][0]["path"]
    config_path.write_text(json.dumps(payload), encoding="utf-8")

    output_root = prepared_pipeline / "rendered"
    with pytest.raises(ValueError, match="output paths must be unique"):
        aggregate_fixture(
            state_root=aggregate_root, output_root=output_root
        )

    assert not output_root.exists()


def test_worker_ip_evidence_with_unicode_line_separator_survives_download(
    tmp_path: Path,
) -> None:
    """Worker IP evidence with unicode line separator survives download."""
    prepare_and_download(tmp_path)
    results = _domain_results_fixture()
    reviewed_domain = results["input_domain_results"][0]
    code = "ip_location_to_review_policy_rejected"
    reviewed_domain.update(
        route_code=code, route_reason="ip location policy rejected the resolved IP set"
    )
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
    _download_worker_result(tmp_path)
    aggregate_root = tmp_path / "aggregate"

    outcome = aggregate_fixture(
        state_root=aggregate_root, output_root=tmp_path / "rendered"
    )

    assert outcome["state"] == "aggregated"
    handoff = worker_aggregate_handoff_path(worker_id=WORKER, state_root=aggregate_root)
    rows = json.loads(handoff.read_text(encoding="utf-8"))["input_domain_results"]
    result = next(row for row in rows if row["input_domain"] == "ads.example.com")
    assert result["ip_location_results"][0]["region_name"] == region
