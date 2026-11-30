"""Focused tests for exact worker artifact receipts and handoffs."""

from __future__ import annotations

import hashlib
import io
import json
import unittest
import zipfile
from pathlib import Path

import pytest

from workflow_pipeline.pipeline_run.artifact_correlation import (
    CorrelationError,
    GitHubActionsAPI,
    correlate_worker,
    receipt_id,
    select_job,
    validate_archive,
)
from workflow_pipeline.worker.cache.repository import CacheSnapshot, merge_worker_caches
from workflow_pipeline.worker.paths import worker_cache_log_path
from workflow_pipeline.worker.worker_to_aggregate_manifest import (
    worker_aggregate_handoff_path,
)

RUN = "123"
BATCH = "batch-123-attempt-1"
WORKER = "worker-01"
ARTIFACT = 456


def job(
    worker: str = WORKER,
    *,
    job_id: int = 10,
    step_conclusions: tuple[str, str] = ("success", "success"),
    conclusion: str = "success",
    step_numbers: tuple[int, int] = (4, 5),
) -> dict:
    """Build a completed worker job record."""
    upload, receipt = step_conclusions
    upload_number, receipt_number = step_numbers
    return {
        "name": f"batch / Run workers ({worker})",
        "id": job_id,
        "status": "completed",
        "conclusion": conclusion,
        "steps": [
            {
                "name": "Upload worker bundle",
                "status": "completed",
                "conclusion": upload,
                "number": upload_number,
            },
            {
                "name": "Record worker artifact receipt",
                "status": "completed",
                "conclusion": receipt,
                "number": receipt_number,
            },
        ],
    }


def successful_result_members(
    worker: str = WORKER, *, batch: str = BATCH
) -> dict[str, bytes]:
    """Return every required document in a successful worker result."""
    path = worker_aggregate_handoff_path(batch_id=batch, worker_id=worker, state_root=Path("."))
    return {path.as_posix(): json.dumps({
        "batch_id": batch, "worker_id": worker, "conclusion": "success",
        "registrable_domain_results": [], "input_domain_results": [], "cache": None,
    }).encode()}


def archive_bytes(members: dict[str, bytes]) -> bytes:
    """Encode one archive from canonical member paths and byte payloads."""
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        for path, payload in members.items():
            archive.writestr(path, payload)
    return stream.getvalue()


def archive_for(worker: str = WORKER, *, batch: str = BATCH) -> bytes:
    """Build a complete successful result archive for a worker."""
    return archive_bytes(successful_result_members(worker, batch=batch))


def archive_digest(payload: bytes) -> str:
    """Return the artifact API digest representation for archive bytes."""
    return f"sha256:{hashlib.sha256(payload).hexdigest()}"


def validate_complete_archive(
    payload: bytes, batch_id: str = BATCH, worker_id: str = WORKER
) -> dict[str, bytes]:
    """Validate a fixture archive with the digest required by the API contract."""
    return validate_archive(
        payload, archive_digest(payload), batch_id, worker_id
    )


class FakeAPI(GitHubActionsAPI):
    """Provide deterministic artifact records without network requests."""

    def __init__(self) -> None:
        super().__init__("https://api.github.com", "oxfa/niamodretlif", "fixture-token")
        self.archive = archive_for()
        self.requested: list[tuple] = []

    def step_log(self, job_id: int, number: int) -> bytes:
        """Return a receipt and record the requested job step."""
        self.requested.append(("step", job_id, number))
        return (
            f"2026-11-22T18:45:08.0783380Z ARTIFACT_RECEIPT {RUN} "
            f"{BATCH} {WORKER} {ARTIFACT}\n"
        ).encode()

    def metadata(self, artifact_id: int) -> dict:
        """Return metadata matching the fake artifact."""
        self.requested.append(("metadata", artifact_id))
        return {
            "id": artifact_id,
            "name": f"worker-to-aggregate_{WORKER}_{BATCH}-attempt-1",
            "expired": False,
            "workflow_run": {"id": int(RUN)},
            "digest": archive_digest(self.archive),
        }

    def artifact_zip(self, artifact_id: int) -> bytes:
        """Return the fake archive and record the download."""
        self.requested.append(("download", artifact_id))
        return self.archive


class CorrelationTests(unittest.TestCase):
    """Exercise receipt and artifact correlation."""

    def test_copied_untouched_job_receipt_uses_exact_id(self) -> None:
        """Test copied untouched job receipt uses exact id."""
        api = FakeAPI()
        files = correlate_worker(api, [job(job_id=99)], RUN, BATCH, WORKER)
        self.assertEqual(set(files), set(successful_result_members()))
        self.assertEqual(
            api.requested, [("step", 99, 5), ("metadata", 456), ("download", 456)]
        )

    def test_artifact_metadata_requires_digest_before_download(self) -> None:
        """Only metadata with a well-formed digest can authorize ZIP validation."""
        for digest_present, digest in (
            (False, None),
            (True, None),
            (True, "sha256:bad"),
            (True, 1),
        ):
            with self.subTest(digest_present=digest_present, digest=digest):
                api = FakeAPI()
                original_metadata = api.metadata

                def metadata(
                    artifact_id: int, read_metadata=original_metadata,
                    include_digest=digest_present, digest_value=digest,
                ) -> dict:
                    result = read_metadata(artifact_id)
                    if include_digest:
                        result["digest"] = digest_value
                    else:
                        result.pop("digest")
                    return result

                api.metadata = metadata
                with self.assertRaisesRegex(CorrelationError, "digest"):
                    correlate_worker(api, [job()], RUN, BATCH, WORKER)
                self.assertEqual(
                    api.requested, [("step", 10, 5), ("metadata", ARTIFACT)]
                )

    def test_rerun_skipping_upload_cannot_select_old_artifact(self) -> None:
        """Test rerun skipping upload cannot select old artifact."""
        api = FakeAPI()
        with self.assertRaises(CorrelationError):
            correlate_worker(
                api,
                [job(step_conclusions=("skipped", "skipped"), conclusion="failure")],
                RUN,
                BATCH,
                WORKER,
            )
        self.assertEqual(api.requested, [])

    def test_failed_job_with_successful_upload_is_rejected(self) -> None:
        """Never accept a worker artifact from a failed worker job."""
        with self.assertRaises(CorrelationError):
            select_job([job(conclusion="failure")], WORKER)

    def test_boolean_ids_and_step_numbers_are_rejected(self) -> None:
        """Booleans and invalid upload/receipt step numbers are rejected."""
        entry = job()
        entry["id"] = True
        with self.assertRaises(CorrelationError):
            select_job([entry], WORKER)
        entry = job()
        entry["steps"][1]["number"] = True
        with self.assertRaises(CorrelationError):
            select_job([entry], WORKER)
        entry = job(step_numbers=(0, 5))
        with self.assertRaises(CorrelationError):
            select_job([entry], WORKER)
        entry = job(step_numbers=(5, 4))
        with self.assertRaises(CorrelationError):
            select_job([entry], WORKER)
        entry = job(step_numbers=(4, 6))
        with self.assertRaises(CorrelationError):
            select_job([entry], WORKER)
        api = GitHubActionsAPI(
            "https://api.github.com", "oxfa/niamodretlif", "test-token"
        )
        api.json = lambda path: {"total_count": True, "jobs": []}
        with self.assertRaises(CorrelationError):
            api.latest_jobs(RUN)
        api.json = lambda path: {"total_count": 1, "jobs": [{"id": True}]}
        with self.assertRaises(CorrelationError):
            api.latest_jobs(RUN)

    def test_receipt_rejects_duplicate_and_wrong_identity(self) -> None:
        """Test receipt rejects duplicate and wrong identity."""
        line = (
            f"2026-11-22T18:45:08.0783380Z ARTIFACT_RECEIPT {RUN} "
            f"{BATCH} {WORKER} {ARTIFACT}\n"
        ).encode()
        with self.assertRaises(CorrelationError):
            receipt_id(line + line, RUN, BATCH, WORKER)
        for run_id, batch_id, worker_id in (
            ("124", BATCH, WORKER),
            (RUN, "batch-other", WORKER),
            (RUN, BATCH, "worker-02"),
        ):
            with self.subTest(run_id=run_id, batch_id=batch_id, worker_id=worker_id):
                with self.assertRaises(CorrelationError):
                    receipt_id(line, run_id, batch_id, worker_id)
        bogus_prefix = (
            f"unexpected ARTIFACT_RECEIPT {RUN} {BATCH} {WORKER} {ARTIFACT}\n"
        ).encode()
        with self.assertRaisesRegex(CorrelationError, "timestamp prefix"):
            receipt_id(bogus_prefix, RUN, BATCH, WORKER)

    def test_receipt_rejects_impossible_timestamp_values(self) -> None:
        """Calendar and clock fields must form a real UTC timestamp."""
        for timestamp in (
            "2026-13-22T18:45:08.0783380Z",
            "2026-02-29T18:45:08.0783380Z",
            "2026-11-22T25:45:08.0783380Z",
            "2026-11-22T18:45:60.0783380Z",
        ):
            log = (
                f"{timestamp} ARTIFACT_RECEIPT {RUN} {BATCH} "
                f"{WORKER} {ARTIFACT}\n"
            ).encode()
            with self.subTest(timestamp=timestamp):
                with self.assertRaisesRegex(CorrelationError, "timestamp prefix"):
                    receipt_id(log, RUN, BATCH, WORKER)

    def test_receipt_rejects_nonpositive_artifact_ids(self) -> None:
        """Only canonical positive decimal artifact IDs are accepted."""
        for artifact_id in ("0", "-1"):
            log = (
                f"2026-11-22T18:45:08.0783380Z ARTIFACT_RECEIPT {RUN} "
                f"{BATCH} {WORKER} {artifact_id}\n"
            ).encode()
            with self.subTest(artifact_id=artifact_id):
                with self.assertRaises(CorrelationError):
                    receipt_id(log, RUN, BATCH, WORKER)

    def test_missing_step_log_is_incomplete_without_fallback(self) -> None:
        """Test missing step log is incomplete without fallback."""
        api = FakeAPI()

        def missing_log(job_id: int, number: int) -> bytes:
            """Simulate a missing receipt log."""
            raise CorrelationError(f"missing log for {job_id} step {number}")

        api.step_log = missing_log
        with self.assertRaises(CorrelationError):
            correlate_worker(api, [job()], RUN, BATCH, WORKER)
        self.assertEqual(api.requested, [])

    def test_unavailable_exact_artifact_does_not_try_an_older_id(self) -> None:
        """Test unavailable exact artifact does not try an older id."""
        api = FakeAPI()

        def unavailable(artifact_id: int) -> bytes:
            """Simulate an unavailable artifact download."""
            api.requested.append(("download", artifact_id))
            raise CorrelationError("artifact unavailable")

        api.artifact_zip = unavailable
        with self.assertRaises(CorrelationError):
            correlate_worker(api, [job()], RUN, BATCH, WORKER)
        self.assertEqual(
            api.requested, [("step", 10, 5), ("metadata", 456), ("download", 456)]
        )

    def test_duplicate_latest_job_names_are_incomplete(self) -> None:
        """Test duplicate latest job names are incomplete."""
        with self.assertRaises(CorrelationError):
            select_job([job(job_id=10), job(job_id=11)], WORKER)

    def test_rejects_wrong_identity_inside_allowed_status_path(self) -> None:
        """Test rejects wrong identity inside allowed status path."""
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            archive.writestr(
                f".workflow_state/status/{BATCH}/{WORKER}.yaml",
                json.dumps({"batch_id": BATCH, "worker_id": "worker-02"}),
            )
        with self.assertRaises(CorrelationError):
            validate_complete_archive(stream.getvalue())

    def test_rejects_wrong_state_identity_and_digest(self) -> None:
        """Test rejects wrong state identity and digest."""
        with self.assertRaises(CorrelationError):
            validate_complete_archive(archive_for(batch="batch-123-attempt-2"))
        with self.assertRaises(CorrelationError):
            validate_archive(archive_for(), "sha256:" + "0" * 64, BATCH, WORKER)

    def test_diagnostic_only_bundle_is_rejected(self) -> None:
        """Diagnostic artifacts from failed jobs cannot enter aggregate."""
        path = worker_cache_log_path(Path("."), batch_id=BATCH, worker_id=WORKER).as_posix()
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            archive.writestr(path, "cache diagnostic")
        with self.assertRaises(CorrelationError):
            validate_complete_archive(stream.getvalue())

    def test_rejects_wrong_identity_inside_allowed_handoff_state(self) -> None:
        """The state member is identity checked even without a status member."""
        path = next(iter(successful_result_members()))
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            archive.writestr(
                path, json.dumps({"batch_id": BATCH, "worker_id": "worker-02"})
            )
        with self.assertRaises(CorrelationError):
            validate_complete_archive(stream.getvalue())

    def test_pagination_requires_complete_jobs(self) -> None:
        """Test pagination requires complete jobs."""
        api = GitHubActionsAPI(
            "https://api.github.com", "oxfa/niamodretlif", "test-token"
        )
        pages = [job(job_id=i) for i in range(1, 102)]
        api.json = lambda path: {
            "total_count": 101,
            "jobs": pages[:100] if path.endswith("&page=1") else pages[100:],
        }
        self.assertEqual(len(api.latest_jobs(RUN)), 101)
        api.json = lambda path: {"total_count": 1, "jobs": []}
        with self.assertRaises(CorrelationError):
            api.latest_jobs(RUN)


@pytest.mark.parametrize("missing", ["conclusion", "registrable_domain_results", "input_domain_results", "cache"])
def test_archive_requires_complete_terminal_document(missing: str) -> None:
    members = successful_result_members()
    path, raw = next(iter(members.items()))
    document = json.loads(raw)
    document.pop(missing)
    with pytest.raises(CorrelationError):
        validate_complete_archive(archive_bytes({path: json.dumps(document).encode()}))


@pytest.mark.parametrize("changes", [
    {"batch_id": "wrong"},
    {"worker_id": "wrong"},
    {"conclusion": "in_progress"},
    {"conclusion": "failure", "failure_reason": "fixture"},
    {"unknown": "unexpected"},
    {"cache": {"sha256": "missing base64 has wrong shape"}},
    {"input_domain_results": ["not a row"]},
])
def test_archive_rejects_invalid_terminal_document(changes: dict) -> None:
    path, raw = next(iter(successful_result_members().items()))
    document = json.loads(raw)
    document.update(changes)
    if document.get("conclusion") == "failure":
        document = {key: document[key] for key in ("batch_id", "worker_id", "conclusion", "failure_reason")}
    with pytest.raises(CorrelationError):
        validate_complete_archive(archive_bytes({path: json.dumps(document).encode()}))


def test_archive_rejects_missing_result_and_legacy_sidecar() -> None:
    with pytest.raises(CorrelationError):
        validate_complete_archive(archive_bytes({}))
    with pytest.raises(CorrelationError):
        validate_complete_archive(archive_bytes({
            **successful_result_members(), ".workflow_state/status/retired.yaml": b"",
        }))


@pytest.mark.parametrize("encoded", ["invalid!", "aW52YWxpZA=="])
def test_invalid_embedded_cache_does_not_invalidate_worker_result(tmp_path, encoded) -> None:
    path, raw = next(iter(successful_result_members().items()))
    document = json.loads(raw)
    document["cache"] = {"sqlite_base64": encoded, "sha256": "0" * 64}
    validate_complete_archive(archive_bytes({path: json.dumps(document).encode()}))
    summary = merge_worker_caches(
        [CacheSnapshot.model_validate(document["cache"]), None],
        target_path=tmp_path / "baseline.sqlite3",
    )
    assert summary["candidate_cache_count"] == 2
    assert summary["invalid_cache_count"] == 1
    assert summary["missing_cache_count"] == 1
    assert summary["merged_cache_count"] == 0
