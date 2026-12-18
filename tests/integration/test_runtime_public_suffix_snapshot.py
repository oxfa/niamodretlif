"""One runtime Public Suffix List snapshot governs a prepared run."""

import hashlib
import json
from contextlib import nullcontext
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock

import pytest
import requests

from tests.support.handoff_test_support import write_prepared_run
from tests.support.public_suffix_test_support import TEST_PSL, fixture_public_suffix_snapshot
from workflow_pipeline.prepare.assignment import (
    PreparedWorkerManifest,
    WorkerAssignmentPlanner,
    WorkerManifestBuildRequest,
)
from workflow_pipeline.prepare.run_writer import PreparedRunWriter
from workflow_pipeline.prepare.prepare_to_aggregate_manifest import load_prepare_aggregate_manifest
from workflow_pipeline.worker.assignment_manifest import (
    load_prepare_worker_assignment,
    write_prepare_worker_handoff,
)
from workflow_pipeline.worker.public_suffix import PublicSuffixSnapshot


@pytest.fixture(name="prepare_cache_file")
def isolated_prepare_cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Provide an isolated PSL cache path for one Prepare test."""
    cache_home = tmp_path / "prepare-cache"
    monkeypatch.setenv("XDG_CACHE_HOME", str(cache_home))
    cache_file = cache_home / "workflow-pipeline" / "public_suffix_list.dat"
    cache_file.parent.mkdir(parents=True)
    return cache_file


def _mock_psl_download(monkeypatch: pytest.MonkeyPatch, content: bytes) -> Mock:
    response = Mock()
    response.iter_content.return_value = iter([content])
    download = Mock(return_value=nullcontext(response))
    monkeypatch.setattr(requests, "get", download)
    return download


def _write_prepare_config(directory: Path, host: str) -> Path:
    source = directory / "source.txt"
    source.write_text(f"{host}\n", encoding="utf-8")
    config = directory / "fixture.yaml"
    config.write_text(json.dumps({
        "sources": [{"id": "fixture", "input": {
            "type": "file", "location": source.name, "format": "plain",
        }}],
        "aggregate": {"output": {
            "filtered": [{"path": "filtered.txt"}],
            "review": "review.csv", "unactionable": "unactionable.txt",
        }},
    }), encoding="utf-8")
    return config


def test_prepare_distributes_one_snapshot_for_offline_validation_and_replay(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, prepare_cache_file: Path,
) -> None:
    """Verify prepare distributes one snapshot for offline validation and replay."""
    snapshot = (
        "// ===BEGIN ICANN DOMAINS===\nnet\n// ===END ICANN DOMAINS===\n"
        "// ===BEGIN PRIVATE DOMAINS===\napps.example.net\n"
        "// ===END PRIVATE DOMAINS===\n"
    )
    download = _mock_psl_download(monkeypatch, snapshot.encode())
    monkeypatch.chdir(tmp_path)
    config = _write_prepare_config(tmp_path, "tenant.apps.example.net")
    writer = PreparedRunWriter()
    completion = tmp_path / "prepare-to-aggregate.json"
    assignments = tmp_path / "assignments"
    def prepare_run():
        return writer.prepare_run(
            config_path=config,
            handoff_output=completion,
            assignments_dir=assignments,
            worker_ids=["worker-01", "worker-02"],
        )

    prepare_run()
    paths, _ = prepare_run()

    download.assert_called_once()
    assert download.call_args.args == ("https://publicsuffix.org/list/public_suffix_list.dat",)
    expected = {"text": snapshot, "sha256": hashlib.sha256(snapshot.encode()).hexdigest()}
    assert prepare_cache_file.read_bytes() == snapshot.encode()
    handoffs = [Path(path) for path in paths.values()]
    for path in [*handoffs, completion]:
        assert json.loads(path.read_bytes())["public_suffix_snapshot"] == expected

    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "downstream-cache"))
    download.reset_mock(side_effect=True)
    download.side_effect = AssertionError("downstream stages must not download the PSL")
    _assert_snapshot_survives_handoff_io(tmp_path, handoffs, completion, expected)
    download.assert_not_called()


def _assert_snapshot_survives_handoff_io(
    tmp_path: Path, handoffs: list[Path], completion: Path, expected: dict[str, str],
) -> None:
    assigned_registrable_domains = set()
    for path in handoffs:
        metadata = load_prepare_worker_assignment(path).prepared_metadata
        assigned_registrable_domains.update(metadata.registrable_domains)
    assert assigned_registrable_domains == {"tenant.apps.example.net"}
    replay = load_prepare_aggregate_manifest(completion).replay_sources()
    assert replay.item_records[0]["target_associations"][0]["registrable_domain"] == (
        "tenant.apps.example.net"
    )

    assignment = load_prepare_worker_assignment(handoffs[0])
    rewritten = write_prepare_worker_handoff(assignment, tmp_path / "rewritten.json")
    assert json.loads(rewritten.read_bytes())["public_suffix_snapshot"] == expected
    assert load_prepare_worker_assignment(rewritten) == assignment

    for path, load in ((handoffs[0], load_prepare_worker_assignment),
                       (completion, load_prepare_aggregate_manifest)):
        payload = json.loads(path.read_bytes())
        original = payload.pop("public_suffix_snapshot")
        path.write_text(json.dumps(payload), encoding="utf-8")
        with pytest.raises(ValueError, match="public_suffix_snapshot"):
            load(path)
        payload["public_suffix_snapshot"] = {
            **original, "text": expected["text"].replace("apps", "other")
        }
        path.write_text(json.dumps(payload), encoding="utf-8")
        with pytest.raises(ValueError, match="checksum mismatch"):
            load(path)


_TRUNCATED_PSL = TEST_PSL.removesuffix("// ===END PRIVATE DOMAINS===\n").encode()


@pytest.mark.parametrize(
    "damaged_cache",
    [_TRUNCATED_PSL, b"\xff"],
    ids=["truncated-list", "invalid-utf8"],
)
def test_prepare_refreshes_a_fresh_damaged_psl_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, prepare_cache_file: Path,
    damaged_cache: bytes,
) -> None:
    """Verify prepare refreshes a fresh damaged PSL cache."""
    prepare_cache_file.write_bytes(damaged_cache)
    download = _mock_psl_download(monkeypatch, TEST_PSL.encode())
    monkeypatch.chdir(tmp_path)
    config = _write_prepare_config(tmp_path, "example.com")
    completion = tmp_path / "handoffs" / "prepare-to-aggregate.json"

    paths, _ = PreparedRunWriter().prepare_run(
        config_path=config,
        handoff_output=completion,
        assignments_dir=completion.parent / "assignments",
        worker_ids=["worker-01"],
    )

    download.assert_called_once()
    assert prepare_cache_file.read_bytes() == TEST_PSL.encode()
    expected = fixture_public_suffix_snapshot()
    for path in (Path(paths["worker-01"]), completion):
        assert json.loads(path.read_bytes())["public_suffix_snapshot"] == expected


def test_prepare_preserves_a_damaged_psl_cache_when_refresh_is_invalid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, prepare_cache_file: Path,
) -> None:
    """Verify prepare preserves a damaged PSL cache when refresh is invalid."""
    damaged_cache = b"\xff"
    prepare_cache_file.write_bytes(damaged_cache)
    cached_mtime = prepare_cache_file.stat().st_mtime_ns
    download = _mock_psl_download(monkeypatch, _TRUNCATED_PSL)
    monkeypatch.chdir(tmp_path)
    config = _write_prepare_config(tmp_path, "example.com")
    completion = tmp_path / "handoffs" / "prepare-to-aggregate.json"

    with pytest.raises(ValueError, match="Public Suffix List is missing the PRIVATE section"):
        PreparedRunWriter().prepare_run(
            config_path=config,
            handoff_output=completion,
            assignments_dir=completion.parent / "assignments",
            worker_ids=["worker-01"],
        )

    download.assert_called_once()
    assert prepare_cache_file.read_bytes() == damaged_cache
    assert prepare_cache_file.stat().st_mtime_ns == cached_mtime
    assert not completion.parent.exists()


def test_prepare_run_rejects_a_planner_that_uses_a_different_snapshot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify preparation rejects a planner that uses a different snapshot."""
    class DifferentSnapshotPlanner(WorkerAssignmentPlanner):
        """Produce a valid Worker assignment using a different PSL snapshot."""
        def build_worker_manifests(
            self, request: WorkerManifestBuildRequest,
        ) -> list[PreparedWorkerManifest]:
            alternate = PublicSuffixSnapshot.from_bytes(
                (request.public_suffix_snapshot.text + "// different snapshot\n").encode()
            )
            return super().build_worker_manifests(
                replace(request, public_suffix_snapshot=alternate)
            )

    monkeypatch.chdir(tmp_path)
    config = _write_prepare_config(tmp_path, "example.com")
    completion = tmp_path / "handoffs" / "prepare-to-aggregate.json"
    assignments = completion.parent / "assignments"
    writer = PreparedRunWriter(assignment_planner=DifferentSnapshotPlanner())

    with pytest.raises(ValueError, match="PSL snapshot mismatch"):
        writer.prepare_run(
            config_path=config,
            handoff_output=completion,
            assignments_dir=assignments,
            worker_ids=["worker-01"],
        )

    assert not completion.parent.exists()


def test_prepare_cannot_publish_worker_and_aggregate_handoffs_for_different_snapshots(
    tmp_path: Path,
) -> None:
    """Verify prepare cannot publish worker and aggregate handoffs for different snapshots."""
    prepared_run = write_prepared_run(
        tmp_path / "original", config_name="block", worker_ids=["worker-01"]
    )
    worker = prepared_run.worker_manifests[0]
    original = worker.manifest.public_suffix_snapshot
    alternate = PublicSuffixSnapshot.from_bytes(
        (original.text + "// different snapshot\n").encode()
    )
    worker.manifest = worker.manifest.model_copy(update={"public_suffix_snapshot": alternate})
    completion = tmp_path / "new-run" / "prepare-to-aggregate.json"
    assignments = completion.parent / "assignments"

    with pytest.raises(ValueError, match="PSL snapshot mismatch"):
        PreparedRunWriter().write(
            prepared_run, handoff_output=completion, assignments_dir=assignments
        )

    assert not completion.parent.exists()
