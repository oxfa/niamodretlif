"""Exercise the Prepare, Worker, and Aggregate handoff end to end."""

from __future__ import annotations

import csv
import hashlib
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
    run_fixture_worker,
    simulate_handoff_download,
    worker_aggregate_handoff_path,
    worker_cache_path,
    write_prepare_aggregate_fixture,
)
from tests.support.worker_result_support import (
    actionable_registrable_domain_row,
    filtered_input_row,
)
from workflow_pipeline.aggregate.review import REVIEW_OUTPUT_COLUMNS
from workflow_pipeline.aggregate.output_merge import AggregateOutputMerger
from workflow_pipeline.aggregate.runner import AggregateRunner, AggregateRunnerServices
from workflow_pipeline.pipeline_run import commands
from workflow_pipeline.worker.assignment_manifest import load_prepare_worker_assignment
from workflow_pipeline.worker.cache.repository import (
    CacheRepository,
    snapshot_worker_cache,
)
from workflow_pipeline.worker.runtime import runner as worker_runner
from workflow_pipeline.worker.worker_to_aggregate_manifest import (
    WorkerAggregateManifest,
    WorkerDomainResultsEnvelope,
    load_worker_aggregate_manifest,
    write_worker_aggregate_manifest,
)


def _domain_results_fixture() -> dict[str, list[dict]]:
    """Return closed worker result rows for the prepared input-domain set."""
    return {
        "registrable_domain_results": [
            actionable_registrable_domain_row(),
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
    evidence = WorkerDomainResultsEnvelope.model_validate(
        results if results is not None else _domain_results_fixture()
    )
    worker_root = tmp_path / "worker"
    assignment = prepare_worker_handoff_path(worker_id=WORKER, state_root=worker_root)
    manifest = load_prepare_worker_assignment(assignment)
    digest = json.loads(assignment.read_bytes())["public_suffix_snapshot"]["sha256"]
    assert set(manifest.prepared_metadata.registrable_domains) == {"example.com", "example.net"}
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
            worker_id=WORKER, conclusion="success", cache=snapshot,
            public_suffix_snapshot_sha256=digest,
            registrable_domain_results=evidence.registrable_domain_results,
            input_domain_results=evidence.input_domain_results,
        ),
        worker_aggregate_handoff_path(state_root=worker_root, worker_id=WORKER),
    )


def _download_worker_result(tmp_path: Path) -> None:
    """Simulate downloading the Worker result into Aggregate's handoff directory."""
    upload = worker_aggregate_handoff_path(
        state_root=tmp_path / "worker", worker_id=WORKER,
    )
    destination = prepare_aggregate_handoff_path(state_root=tmp_path / "aggregate").parent
    simulate_handoff_download(upload, destination)


def _assert_published_outputs(
    publish_root: Path, profile: str, expected_filtered: bytes,
) -> None:
    """Verify the files and bytes published by this Block profile."""
    filtered = publish_root / f"output/filtered/{profile}.txt"
    unactionable = publish_root / f"output/unactionable/{profile}.txt"
    review_path = publish_root / f"output/review/{profile}.csv"
    assert {path for path in publish_root.rglob("*") if path.is_file()} == {
        filtered, unactionable, review_path,
    }
    assert filtered.read_bytes() == expected_filtered
    assert unactionable.read_bytes() == b"bad.example.net\n"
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
    assert review_path.read_bytes() == expected_review.getvalue().encode("utf-8")


def _assert_aggregate(tmp_path: Path, profile: str, expected_filtered: bytes) -> None:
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
    _assert_published_outputs(publish_root, profile, expected_filtered)
    assert outcome["final_state_paths"] == {
        "cache": str(cache),
    }
    assert prepare_handoff.is_file()
    with closing(sqlite3.connect(cache)) as db:
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert db.execute("SELECT domain FROM delegation_history").fetchall() == [
            ("example.net",)
        ]


@pytest.mark.parametrize(
    ("profile", "expected_filtered"),
    [
        ("block", b"co.uk\n"),
        ("block_easylist", b"||co.uk^\n/example.*/\n"),
    ],
)
def test_aggregate_cli_publishes_from_restored_handoffs(
    tmp_path: Path, profile: str, expected_filtered: bytes,
) -> None:
    """Publish the expected files and cache from transferred Prepare and Worker data."""
    prepare_and_download(tmp_path, config_name=profile)
    _finish_worker(tmp_path)
    _download_worker_result(tmp_path)
    _assert_aggregate(tmp_path, profile, expected_filtered)


def test_aggregate_removes_stale_review_when_workers_have_no_review_rows(
    tmp_path: Path,
) -> None:
    """Remove the current profile's stale CSV when the run has no review rows."""
    prepare_and_download(tmp_path, config_name="direct")
    results = _domain_results_fixture()
    results["input_domain_results"][0] = filtered_input_row("ads.example.com")
    _finish_worker(tmp_path, results=results)
    _download_worker_result(tmp_path)
    publish_root = tmp_path / "rendered"
    review_path = publish_root / "output/review/direct.csv"
    review_path.parent.mkdir(parents=True)
    review_path.write_text("host\nstale.example.com\n", encoding="utf-8")
    other_review = review_path.with_name("block.csv")
    other_review.write_bytes(b"host\nblock.example.com\n")

    outcome = aggregate_fixture(
        state_root=tmp_path / "aggregate", output_root=publish_root
    )

    assert outcome["state"] == "aggregated"
    assert outcome["final_output_paths"]["review"] == "output/review/direct.csv"
    assert not review_path.exists()
    assert other_review.read_bytes() == b"host\nblock.example.com\n"


@pytest.mark.parametrize("case", ["matching", "mismatch", "missing", "failed"])
def test_aggregate_checks_the_psl_digest_from_the_worker_run(
    prepared_pipeline: Path, monkeypatch: pytest.MonkeyPatch, case: str,
) -> None:
    """Verify aggregate checks the PSL digest from the worker run."""
    worker_root = prepared_pipeline / "worker"
    assignment = prepare_worker_handoff_path(state_root=worker_root, worker_id=WORKER)
    payload = json.loads(assignment.read_bytes())
    snapshot = payload["public_suffix_snapshot"]
    if case == "mismatch":
        # Change a rule that leaves this fixture's registrable domains unchanged.
        snapshot["text"] = snapshot["text"].replace("blogspot.com\n", "tenant.example.org\n")
        snapshot["sha256"] = hashlib.sha256(snapshot["text"].encode()).hexdigest()
        assignment.write_text(json.dumps(payload), encoding="utf-8")

    async def run_pipeline(*_args, **_kwargs):
        if case == "failed":
            raise ValueError("fixture runtime failure")
        return WorkerDomainResultsEnvelope.model_validate(_domain_results_fixture())

    monkeypatch.setattr(worker_runner, "run_prepared_pipeline_async", run_pipeline)
    worker = run_fixture_worker(worker_id=WORKER, state_root=worker_root)
    assert worker["overall_conclusion"] == ("failure" if case == "failed" else "success")
    handoff = worker_aggregate_handoff_path(state_root=worker_root, worker_id=WORKER)
    terminal = json.loads(handoff.read_bytes())
    if case == "missing":
        terminal.pop("public_suffix_snapshot_sha256", None)
        handoff.write_text(json.dumps(terminal), encoding="utf-8")
    _download_worker_result(prepared_pipeline)

    aggregate_root = prepared_pipeline / "aggregate"
    publish_root = prepared_pipeline / "rendered"
    if case in {"mismatch", "missing"}:
        message = (
            "PSL snapshot digest mismatch"
            if case == "mismatch"
            else "public_suffix_snapshot_sha256"
        )
        with pytest.raises(ValueError, match=message):
            aggregate_fixture(state_root=aggregate_root, output_root=publish_root)
        assert not publish_root.exists()
        assert not (aggregate_root / "worker-cache-merged.sqlite3").exists()
        if case == "mismatch":
            assert terminal["public_suffix_snapshot_sha256"] == snapshot["sha256"]
    else:
        assert terminal["public_suffix_snapshot_sha256"] == snapshot["sha256"]
        outcome = aggregate_fixture(state_root=aggregate_root, output_root=publish_root)
        assert outcome["state"] == ("failed" if case == "failed" else "aggregated")


def test_duplicate_final_output_still_merges_cache(
    prepared_pipeline: Path, monkeypatch, capsys,
) -> None:
    """Report duplicate output through the CLI and retain the merged cache."""
    _finish_worker(prepared_pipeline)
    _download_worker_result(prepared_pipeline)

    class DuplicateResultMerger(AggregateOutputMerger):
        """Provide overlapping result sections to exercise duplicate detection."""
        def validate_unique_result_rows(self, source_payloads):
            sections = list(source_payloads)
            _, rows = sections[0]
            super().validate_unique_result_rows([*sections, ("duplicate", [next(iter(rows))])])

    root = prepared_pipeline / "aggregate"
    runner = AggregateRunner(
        AggregateRunnerServices(output_merger=DuplicateResultMerger())
    )
    monkeypatch.setattr(commands, "AggregateRunner", lambda: runner)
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


def test_aggregate_rejects_overlapping_publish_destinations(tmp_path: Path) -> None:
    """Restored output settings must preserve the config's unique destinations."""
    aggregate_root = tmp_path / "aggregate"
    write_prepare_aggregate_fixture(aggregate_root)
    config_path = prepare_aggregate_handoff_path(state_root=aggregate_root)
    payload = json.loads(config_path.read_text(encoding="utf-8"))
    payload["output"]["review"] = payload["output"]["filtered"][0]["path"]
    config_path.write_text(json.dumps(payload), encoding="utf-8")

    output_root = tmp_path / "rendered"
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
    manifest = load_worker_aggregate_manifest(handoff, worker_id=WORKER)
    result = next(
        row for row in manifest.input_domain_results if row.input_domain == "ads.example.com"
    )
    assert result.ip_location_results[0].region_name == region
