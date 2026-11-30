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
    assert_json_artifacts_match_declared_members,
    prepare_and_restore,
)

from tests.support.worker_result_support import actionable_root_row

from workflow_pipeline.aggregate.runner import AggregateBatchRunner
from workflow_pipeline.pipeline_run.handoff_io import read_strict_json, read_yaml, write_json, write_yaml
from workflow_pipeline.paths import PathLayout
from workflow_pipeline.pipeline_run import artifact_correlation
from workflow_pipeline.pipeline_run.artifact_correlation import GitHubActionsAPI
from workflow_pipeline.pipeline_run.commands import main as pipeline_main
from workflow_pipeline.pipeline_run.handoffs import (
    HandoffRequest,
    restore_handoff,
    stage_handoff,
)
from workflow_pipeline.prepare.prepare_to_worker_manifest import (
    load_prepare_worker_manifest_for_worker,
)
from workflow_pipeline.routing.policies import ROUTE_REASON_TEXT
from workflow_pipeline.routing.route_codes import RouteCode
from workflow_pipeline.worker.cache.repository import CacheRepository
from workflow_pipeline.worker.output.rows import REVIEW_OUTPUT_COLUMNS
from workflow_pipeline.worker.status.lifecycle import (
    WorkerStatusFailureRequest,
    WorkerStatusFinalizeRequest,
    WorkerStatusIdentity,
    WorkerStatusLifecycle,
    finalize_worker_statuses,
    initialize_worker_statuses,
)
from workflow_pipeline.worker.runtime.runner import run_worker
from workflow_pipeline.worker.worker_to_aggregate_manifest import (
    finalize_worker_aggregate_handoff,
    load_worker_aggregate_manifest,
    parse_worker_domain_results_jsonl_text,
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
    assert initialize_worker_statuses(
        batch_id=BATCH, worker_id=WORKER, state_root=worker_root
    )["conclusion"] == "success"
    manifest = load_prepare_worker_manifest_for_worker(
        batch_id=BATCH, worker_id=WORKER, state_root=worker_root
    )
    paths = manifest.resolve_paths(worker_root)
    assigned_roots = set(manifest.prepared_metadata.delegation_roots)
    assert assigned_roots == {"example.com", "example.net"}
    paths["unactionable"].parent.mkdir(parents=True, exist_ok=True)
    paths["unactionable"].write_text("bad.example.net\n", encoding="utf-8")
    paths["review"].parent.mkdir(parents=True, exist_ok=True)
    with paths["review"].open("w", encoding="utf-8", newline="") as handle:
        review = csv.DictWriter(handle, fieldnames=REVIEW_OUTPUT_COLUMNS)
        review.writeheader()
        review.writerow(
            {
                "host": "ads.example.com",
                "registrable_domain": "example.com",
                "route_code": results["input_domain_results"][0]["route_code"],
                "review_reason": "fixture reason",
            }
        )
    paths["domain_results"].parent.mkdir(parents=True, exist_ok=True)
    paths["domain_results"].write_text(
        json.dumps(results, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
    worker_log = manifest.resolve_log_path(worker_root)
    worker_log.parent.mkdir(parents=True, exist_ok=True)
    worker_log.write_text("worker fixture log\n", encoding="utf-8")
    cache_log = PathLayout(worker_root).output.worker_cache_log_path(
        batch_id=BATCH, worker_id=WORKER
    )
    cache_log.write_text("cache fixture log\n", encoding="utf-8")
    cache = CacheRepository.load(paths["cache"])
    cache.close()
    with closing(sqlite3.connect(paths["cache"])) as db:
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
    result = finalize_worker_aggregate_handoff(
        batch_id=BATCH, worker_id=WORKER, state_root=worker_root
    )
    assert (
        result["handoff_finalized"] and result["cache_snapshot_mode"] == "sqlite_backup"
    )
    finalize_worker_statuses(
        WorkerStatusFinalizeRequest(
            identity=WorkerStatusIdentity(BATCH, WORKER, worker_root),
            output_commit_sha="",
            push_retry_count=0,
            fallback_conclusion="success",
        )
    )


@pytest.mark.parametrize("json_value", ["null", "[]", '"text"', "17"])
def test_worker_handoff_rejects_non_object_domain_result_envelope(
    tmp_path: Path, json_value: str
) -> None:
    """Reject valid JSON values that cannot represent a result envelope."""
    prepare_and_restore(tmp_path)
    worker_root = tmp_path / "worker"
    manifest = load_prepare_worker_manifest_for_worker(
        batch_id=BATCH, worker_id=WORKER, state_root=worker_root
    )
    results_path = manifest.resolve_paths(worker_root)["domain_results"]
    results_path.parent.mkdir(parents=True, exist_ok=True)
    results_path.write_text(f"{json_value}\n", encoding="utf-8")

    with pytest.raises(ValueError):
        finalize_worker_aggregate_handoff(
            batch_id=BATCH, worker_id=WORKER, state_root=worker_root
        )

    handoff_path = PathLayout(worker_root).workflow_state.worker_aggregate_manifest_path(
        batch_id=BATCH, worker_id=WORKER
    )
    assert not handoff_path.exists()


def test_worker_handoff_serializes_domain_results_as_jsonl(
    tmp_path: Path,
) -> None:
    """The worker artifact's domain-results member uses its declared JSONL form."""
    prepare_and_restore(tmp_path)
    _finish_worker(tmp_path)
    path = PathLayout(tmp_path / "worker").workflow_state.worker_handoff_domain_results_path(
        batch_id=BATCH, worker_id=WORKER
    )

    envelope = parse_worker_domain_results_jsonl_text(
        path.read_text(encoding="utf-8")
    )

    assert [row.registrable_domain for row in envelope.registrable_domain_results] == [
        "example.com",
        "example.net",
    ]


@pytest.mark.parametrize(
    "review_csv",
    [
        "host,registrable_domain\nads.example.com,example.com\n",
        ",".join(REVIEW_OUTPUT_COLUMNS) + "\nads.example.com\n",
        ",".join(REVIEW_OUTPUT_COLUMNS)
        + "\n"
        + ",".join(["value"] * (len(REVIEW_OUTPUT_COLUMNS) + 1))
        + "\n",
    ],
    ids=["wrong-header", "short-row", "extra-cell"],
)
def test_worker_handoff_rejects_malformed_review_csv(
    tmp_path: Path, review_csv: str
) -> None:
    """Finalization rejects malformed review data instead of repairing it."""
    prepare_and_restore(tmp_path)
    worker_root = tmp_path / "worker"
    status = initialize_worker_statuses(
        batch_id=BATCH, worker_id=WORKER, state_root=worker_root
    )
    assert status["conclusion"] == "success"
    manifest = load_prepare_worker_manifest_for_worker(
        batch_id=BATCH, worker_id=WORKER, state_root=worker_root
    )
    review_path = manifest.resolve_paths(worker_root)["review"]
    review_path.parent.mkdir(parents=True, exist_ok=True)
    review_path.write_text(review_csv, encoding="utf-8")

    with pytest.raises(ValueError, match="invalid CSV"):
        finalize_worker_aggregate_handoff(
            batch_id=BATCH, worker_id=WORKER, state_root=worker_root
        )


@pytest.mark.parametrize(
    "result_kind", ["unactionable", "review", "domain_results"]
)
def test_worker_handoff_rejects_domains_outside_its_assignment(
    tmp_path: Path, result_kind: str
) -> None:
    """Reject every worker result file that reports an unassigned domain."""
    prepare_and_restore(tmp_path)
    worker_root = tmp_path / "worker"
    manifest = load_prepare_worker_manifest_for_worker(
        batch_id=BATCH, worker_id=WORKER, state_root=worker_root
    )
    paths = manifest.resolve_paths(worker_root)

    if result_kind == "unactionable":
        paths["unactionable"].parent.mkdir(parents=True, exist_ok=True)
        paths["unactionable"].write_text("outside.example.org\n", encoding="utf-8")
    elif result_kind == "review":
        paths["review"].parent.mkdir(parents=True, exist_ok=True)
        with paths["review"].open("w", encoding="utf-8", newline="") as handle:
            review = csv.DictWriter(handle, fieldnames=REVIEW_OUTPUT_COLUMNS)
            review.writeheader()
            review.writerow(
                {
                    "host": "ads.outside.example.org",
                    "registrable_domain": "outside.example.org",
                    "review_reason": "fixture reason",
                }
            )
    else:
        results = _domain_results_fixture()
        outside = results["input_domain_results"][0]
        outside["input_domain"] = "outside.example.org"
        outside["registrable_domain"] = "example.org"
        outside["host_resolution_results"][0]["host"] = "outside.example.org"
        paths["domain_results"].parent.mkdir(parents=True, exist_ok=True)
        paths["domain_results"].write_text(
            json.dumps(results, separators=(",", ":")) + "\n",
            encoding="utf-8",
        )

    with pytest.raises(ValueError):
        finalize_worker_aggregate_handoff(
            batch_id=BATCH, worker_id=WORKER, state_root=worker_root
        )


def test_worker_handoff_rejects_duplicate_unactionable_domains(
    tmp_path: Path,
) -> None:
    """Reject duplicate domain values before finalizing the worker result."""
    prepare_and_restore(tmp_path)
    worker_root = tmp_path / "worker"
    manifest = load_prepare_worker_manifest_for_worker(
        batch_id=BATCH, worker_id=WORKER, state_root=worker_root
    )
    paths = manifest.resolve_paths(worker_root)
    paths["unactionable"].parent.mkdir(parents=True, exist_ok=True)
    paths["unactionable"].write_text("example.net\nexample.net\n", encoding="utf-8")
    paths["domain_results"].parent.mkdir(parents=True, exist_ok=True)
    paths["domain_results"].write_text(
        json.dumps(_domain_results_fixture(), separators=(",", ":")) + "\n",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="contain duplicates"):
        finalize_worker_aggregate_handoff(
            batch_id=BATCH, worker_id=WORKER, state_root=worker_root
        )


def test_missing_worker_status_fails_success_finalization_cli(tmp_path: Path) -> None:
    """A participating worker cannot pass success finalization without status."""
    prepare_and_restore(tmp_path)
    worker_root = tmp_path / "worker"
    status_path = PathLayout(worker_root).workflow_state.worker_status_path(
        batch_id=BATCH, worker_id=WORKER
    )
    status_path.unlink(missing_ok=True)
    invocation = [
        sys.executable,
        str(PROJECT_ROOT / "src/pipeline_run.py"),
        "finalize-worker-statuses",
        "--state-root",
        str(worker_root),
        "--batch-id",
        BATCH,
        "--worker-id",
        WORKER,
        "--output-commit-sha",
        "",
        "--push-retry-count",
        "0",
        "--fallback-conclusion",
        "success",
    ]

    result = subprocess.run(
        invocation, cwd=PROJECT_ROOT, capture_output=True, text=True, check=False
    )

    assert result.returncode != 0
    assert "worker status file is missing during finalization" in result.stderr


def test_missing_worker_status_is_written_as_failure_on_failure_finalization(
    tmp_path: Path,
) -> None:
    """Failure finalization still records a terminal status when status is absent."""
    prepare_and_restore(tmp_path)
    worker_root = tmp_path / "worker"
    status_path = PathLayout(worker_root).workflow_state.worker_status_path(
        batch_id=BATCH, worker_id=WORKER
    )
    status_path.unlink(missing_ok=True)

    written_paths = finalize_worker_statuses(
        WorkerStatusFinalizeRequest(
            identity=WorkerStatusIdentity(BATCH, WORKER, worker_root),
            output_commit_sha="",
            push_retry_count=0,
            fallback_conclusion="failure",
            fallback_failure_reason="worker failed before status initialization",
        )
    )

    assert written_paths == [
        PathLayout(worker_root).workflow_state.worker_status_path(
            batch_id=BATCH, worker_id=WORKER
        ).relative_to(worker_root).as_posix()
    ]
    assert read_yaml(status_path)["conclusion"] == "failure"
    assert read_yaml(status_path)["failure_reason"] == (
        "worker failed before status initialization"
    )


def test_missing_prepare_worker_manifest_fails_closed(tmp_path: Path) -> None:
    """A configured worker without its prepared manifest is a handoff failure."""
    worker_root = tmp_path / "worker"
    status = initialize_worker_statuses(
        batch_id=BATCH, worker_id=WORKER, state_root=worker_root
    )

    assert status["conclusion"] == "failure"
    assert "prepare worker configuration is missing" in status["failure_reason"]

    payload = run_worker(
        batch_id=BATCH,
        worker_id=WORKER,
        source_root=PROJECT_ROOT,
        state_root=worker_root,
    )
    assert payload["overall_conclusion"] == "failure"
    assert "conclusion" not in payload
    assert "prepare worker configuration is missing" in payload["error_reason"]

    invocation = [
        sys.executable,
        str(PROJECT_ROOT / "src/pipeline_run.py"),
        "worker",
        "--source-root",
        str(PROJECT_ROOT),
        "--state-root",
        str(worker_root),
        "--batch-id",
        BATCH,
        "--worker-id",
        WORKER,
    ]
    command_result = subprocess.run(
        invocation, cwd=PROJECT_ROOT, capture_output=True, text=True, check=False
    )
    assert command_result.returncode != 0
    assert json.loads(command_result.stdout)["overall_conclusion"] == "failure"

    handoff = finalize_worker_aggregate_handoff(
        batch_id=BATCH, worker_id=WORKER, state_root=worker_root
    )
    assert handoff["handoff_finalized"] is False
    assert "prepare worker configuration is missing" in handoff["error_reason"]

    status_path = PathLayout(worker_root).workflow_state.worker_status_path(
        batch_id=BATCH, worker_id=WORKER
    )
    assert read_yaml(status_path)["conclusion"] == "failure"


@pytest.mark.parametrize(
    "operation", ["initialize", "finalize", "record_failure", "run"]
)
@pytest.mark.parametrize(
    ("identity_field", "mismatched_value"),
    [("batch_id", "other-batch"), ("worker_id", "other-worker")],
)
def test_worker_status_identity_mismatch_is_never_overwritten(
    tmp_path: Path,
    operation: str,
    identity_field: str,
    mismatched_value: str,
) -> None:
    """Every worker lifecycle path rejects a status for another identity."""
    prepare_and_restore(tmp_path)
    worker_root = tmp_path / "worker"
    identity = WorkerStatusIdentity(BATCH, WORKER, worker_root)
    initialize_worker_statuses(
        batch_id=BATCH, worker_id=WORKER, state_root=worker_root
    )
    status_path = PathLayout(worker_root).workflow_state.worker_status_path(
        batch_id=BATCH, worker_id=WORKER
    )
    original_payload = read_yaml(status_path)
    mismatched_payload = dict(original_payload)
    mismatched_payload[identity_field] = mismatched_value
    write_yaml(status_path, mismatched_payload)

    if operation == "run":
        result = run_worker(
            batch_id=BATCH,
            worker_id=WORKER,
            source_root=PROJECT_ROOT,
            state_root=worker_root,
        )
        assert result["overall_conclusion"] == "failure"
        assert "conclusion" not in result
        assert result["status_recording_error"]
    else:
        with pytest.raises(ValueError, match="worker status identity mismatch"):
            _exercise_worker_status_operation(operation, worker_root, identity)

    assert read_yaml(status_path) == mismatched_payload


def _exercise_worker_status_operation(
    operation: str, worker_root: Path, identity: WorkerStatusIdentity
) -> None:
    if operation == "initialize":
        initialize_worker_statuses(
            batch_id=BATCH, worker_id=WORKER, state_root=worker_root
        )
    elif operation == "finalize":
        finalize_worker_statuses(
            WorkerStatusFinalizeRequest(
                identity=identity,
                output_commit_sha="",
                push_retry_count=0,
                fallback_conclusion="success",
            )
        )
    elif operation == "record_failure":
        WorkerStatusLifecycle().record_failure(
            WorkerStatusFailureRequest(
                identity=identity, failure_reason="fixture failure"
            )
        )
    else:
        raise AssertionError(f"unknown status operation: {operation}")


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
            "name": f"worker-to-aggregate_{WORKER}_{BATCH}",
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
    cache_log = PathLayout(worker_root).output.worker_cache_log_path(
        batch_id=BATCH, worker_id=WORKER
    )
    worker_bundle = tmp_path / "worker-bundle"
    worker_request = HandoffRequest("worker-aggregate", BATCH, worker_id=WORKER)
    stage_handoff(
        state_root=worker_root, destination=worker_bundle, request=worker_request
    )
    worker_members = PathLayout(worker_root).worker_to_aggregator.members(
        batch_id=BATCH, worker_id=WORKER
    )
    assert_json_artifacts_match_declared_members(
        worker_bundle, {member.archive_path for member in worker_members}
    )
    staged_cache = worker_bundle / PathLayout(
        Path(".")
    ).workflow_state.worker_handoff_cache_path(batch_id=BATCH, worker_id=WORKER)
    _assert_staged_cache(staged_cache)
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
    assert (
        restored_bundle / cache_log.relative_to(worker_root)
    ).read_text() == "cache fixture log\n"
    assert (
        hashlib.sha256(
            (restored_bundle / staged_cache.relative_to(worker_bundle)).read_bytes()
        ).digest()
        == hashlib.sha256(staged_cache.read_bytes()).digest()
    )
    restore_handoff(
        state_root=aggregate_root, source=restored_bundle, request=worker_request
    )


def _assert_staged_cache(staged_cache: Path) -> None:
    with closing(sqlite3.connect(staged_cache)) as db:
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert db.execute("SELECT domain FROM delegation_history").fetchall() == [
            ("example.net",)
        ]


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
    assert set(readiness) == {"state", "batch_id", "worker_ids", "status_payloads"}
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
    assert (
        "worker fixture log"
        in (aggregate_root / outcome["final_debug_paths"]["runtime_log"]).read_text()
    )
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


def _assert_worker_results_without_input_manifest(aggregate_root: Path) -> None:
    """Aggregate consumes worker results without restoring worker assignments."""
    paths = PathLayout(aggregate_root).workflow_state
    worker_config = paths.prepare_worker_config_path(
        batch_id=BATCH, worker_id=WORKER
    )
    assert not worker_config.exists()

    manifest = load_worker_aggregate_manifest(
        paths.worker_aggregate_manifest_path(batch_id=BATCH, worker_id=WORKER),
        state_root=aggregate_root,
        batch_id=BATCH,
        worker_id=WORKER,
    )

    assert manifest.handoff_finalized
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
    config_path = layout.workflow_state.batch_root(batch_id=BATCH) / "aggregate-input-manifest.json"
    payload = read_strict_json(config_path)
    payload["output"]["review"] = payload["output"]["filtered"][0]["path"]
    write_json(config_path, payload)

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
