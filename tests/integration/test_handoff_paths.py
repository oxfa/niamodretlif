"""Contract tests for canonical inter-job archive paths."""

import json
from pathlib import Path

import pytest
import yaml

from tests.support.handoff_test_support import (
    write_prepare_aggregate_fixture,
    write_prepare_worker_fixture,
)
from workflow_pipeline.pipeline_run.handoffs import (
    HandoffRequest,
    restore_handoff,
    stage_handoff,
    stage_worker_inputs,
    validate_worker_inputs,
)
from workflow_pipeline.pipeline_run.settings import default_worker_ids
from workflow_pipeline.prepare.prepare_to_aggregate_manifest import (
    prepare_aggregate_handoff_path,
)
from workflow_pipeline.prepare.prepare_to_worker_manifest import (
    prepare_worker_handoff_path,
)
from workflow_pipeline.worker.worker_to_aggregate_manifest import (
    worker_aggregate_handoff_path,
)

BATCH = "batch-123-attempt-1"


def _write(root: Path, relative: str, data: bytes) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def _prepare_files(root: Path) -> dict[str, bytes]:
    write_prepare_aggregate_fixture(root, BATCH)
    return _files(root)


def _worker_files(
    root: Path, worker: str, *, batch_id: str = BATCH
) -> dict[str, bytes]:
    write_prepare_worker_fixture(root, batch_id=BATCH, worker_id=worker)
    path = prepare_worker_handoff_path(
        state_root=root, batch_id=BATCH, worker_id=worker
    )
    contents = json.loads(path.read_text())
    contents["batch_id"] = batch_id
    path.write_text(json.dumps(contents))
    return {path.relative_to(root).as_posix(): path.read_bytes()}


def _files(root: Path) -> dict[str, bytes]:
    return {
        p.relative_to(root).as_posix(): p.read_bytes()
        for p in root.rglob("*")
        if p.is_file()
    }


def test_handoffs_preserve_canonical_members() -> None:
    root = Path("/workspace")
    assert prepare_worker_handoff_path(
        state_root=root, batch_id=BATCH, worker_id="worker-01"
    ) == (
        root
        / ".workflow_state/batches"
        / BATCH
        / "workers/worker-01/prepare-to-worker-01-handoff.json"
    )
    assert prepare_aggregate_handoff_path(state_root=root, batch_id=BATCH) == (
        root / ".workflow_state/batches" / BATCH / "prepare-to-aggregate-handoff.json"
    )
    assert worker_aggregate_handoff_path(
        state_root=root, batch_id=BATCH, worker_id="worker-02"
    ) == (
        root
        / ".workflow_state/worker-results"
        / BATCH
        / "worker-02/worker-02-to-aggregate-handoff.json"
    )


@pytest.mark.parametrize("value", ["", ".", "..", "../worker", "a/b"])
def test_handoff_identity_rejects_paths(value: str) -> None:
    """Handoff identity rejects paths."""
    with pytest.raises(ValueError):
        prepare_aggregate_handoff_path(batch_id=value, state_root=Path("."))


def test_worker_count_respects_matrix_bound() -> None:
    """Worker count respects matrix bound."""
    assert len(default_worker_ids(1)) == 1
    assert len(default_worker_ids(18)) == 18
    assert len(default_worker_ids(20)) == 20
    for value in (21, 0, 256, 257):
        with pytest.raises(ValueError, match="between 1 and 20"):
            default_worker_ids(value)


@pytest.mark.parametrize("count", [1, 18, 20])
def test_worker_staging_contains_one_isolated_bundle_per_worker(
    tmp_path: Path, count: int
) -> None:
    """Generate one official upload for each isolated staged worker bundle."""
    root, destination = tmp_path / "source", tmp_path / "staged"
    action_path = tmp_path / "upload-worker-inputs" / "action.yml"
    ids = default_worker_ids(count)
    expected = {worker: _worker_files(root, worker) for worker in ids}
    stage_worker_inputs(
        state_root=root,
        batch_id=BATCH,
        worker_ids_json=json.dumps(ids),
        destination=destination,
    )
    validate_worker_inputs(
        state_root=root,
        batch_id=BATCH,
        worker_ids_json=json.dumps(ids),
        destination=destination,
        upload_action=action_path,
    )
    assert {p.name for p in destination.iterdir()} == set(ids)
    runs = yaml.safe_load(action_path.read_text(encoding="utf-8"))["runs"]
    assert runs["using"] == "composite"
    assert len(runs["steps"]) == len(ids)
    for worker, step in zip(ids, runs["steps"], strict=True):
        assert step["uses"] == "actions/upload-artifact@v7"
        assert step["with"] == {
            "name": f"prepare-to-worker_{worker}_{BATCH}",
            "path": (destination / worker).as_posix(),
            "include-hidden-files": "true",
            "if-no-files-found": "error",
        }
        assert _files(destination / worker) == expected[worker]


def test_worker_staging_validator_rejects_missing_manifest(
    tmp_path: Path,
) -> None:
    """A staged worker must have its manifest before upload steps are emitted."""
    root, destination = tmp_path / "source", tmp_path / "staged"
    worker = "worker-01"
    _worker_files(root, worker)
    args = {
        "state_root": root,
        "batch_id": BATCH,
        "worker_ids_json": json.dumps([worker]),
        "destination": destination,
    }
    stage_worker_inputs(**args)
    validate_worker_inputs(**args)
    prepare_worker_handoff_path(
        state_root=destination / worker, batch_id=BATCH, worker_id=worker
    ).unlink()
    action_path = tmp_path / "upload-worker-inputs" / "action.yml"
    with pytest.raises(ValueError, match="invalid staged worker files"):
        validate_worker_inputs(**args, upload_action=action_path)
    assert not action_path.exists()


def test_success_staging_rejects_missing_runtime_member(tmp_path: Path) -> None:
    """Success staging rejects missing runtime member."""
    with pytest.raises(FileNotFoundError, match="required handoff member missing"):
        stage_handoff(
            state_root=tmp_path / "source",
            destination=tmp_path / "destination",
            request=HandoffRequest("prepare-aggregate", BATCH),
        )


def test_prepare_staging_copies_expected_files_without_worker_inputs(
    tmp_path: Path,
) -> None:
    """Prepare staging copies expected files without worker inputs."""
    root, destination = tmp_path / "source", tmp_path / "staged"
    expected = _prepare_files(root)
    _worker_files(root, "worker-01")
    _worker_files(root, "worker-02")
    _write(root, "validate-settings.log", b"validation log\n")
    stage_handoff(
        state_root=root,
        destination=destination,
        request=HandoffRequest("prepare-aggregate", BATCH),
    )
    assert _files(destination) == expected
    restored = tmp_path / "restored"
    restore_handoff(
        state_root=restored,
        source=destination,
        request=HandoffRequest("prepare-aggregate", BATCH, config_name="block"),
    )
    assert _files(restored) == expected


@pytest.mark.parametrize("with_json", [False, True], ids=["only-yaml", "extra-yaml"])
def test_restore_rejects_retired_prepare_aggregate_yaml(
    tmp_path: Path, with_json: bool
) -> None:
    """Require the combined manifest and reject undeclared YAML members."""
    source, restored = tmp_path / "source", tmp_path / "restored"
    _prepare_files(source)
    manifest = prepare_aggregate_handoff_path(state_root=source, batch_id=BATCH)
    batch = manifest.parent
    payload = json.loads(manifest.read_bytes())
    terminal_rows = payload.pop("preparation_terminal_rows")
    (batch / "output-config.yaml").write_text(yaml.safe_dump(payload), encoding="utf-8")
    (batch / "preparation-terminal.yaml").write_text(
        yaml.safe_dump(terminal_rows),
        encoding="utf-8",
    )
    if with_json:
        error, message = (
            ValueError,
            r"unexpected handoff file: .*(?:output-config|preparation-terminal)\.yaml",
        )
    else:
        manifest.unlink()
        error, message = (
            FileNotFoundError,
            r"required handoff member missing: .*prepare-to-aggregate-handoff\.json",
        )

    with pytest.raises(error, match=message):
        restore_handoff(
            state_root=restored,
            source=source,
            request=HandoffRequest("prepare-aggregate", BATCH, config_name="block"),
        )
    assert not restored.exists()


@pytest.mark.parametrize("phase", ["stage", "restore"])
@pytest.mark.parametrize("invalid_json", ["yaml", "duplicate-key", "nonfinite-number"])
def test_prepare_aggregate_rejects_invalid_manifest_before_copy(
    tmp_path: Path,
    phase: str,
    invalid_json: str,
) -> None:
    """Decode the complete manifest strictly at both archive boundaries."""
    source, destination = tmp_path / "source", tmp_path / "destination"
    _prepare_files(source)
    manifest = prepare_aggregate_handoff_path(state_root=source, batch_id=BATCH)
    valid = json.dumps(json.loads(manifest.read_bytes()))
    malformed = {
        "yaml": yaml.safe_dump(json.loads(valid)),
        "duplicate-key": valid.replace('"output": {', '"output": {}, "output": {'),
        "nonfinite-number": valid.replace(
            '"preparation_terminal_rows": []', '"preparation_terminal_rows": [1e999]'
        ),
    }
    assert malformed[invalid_json] != valid
    manifest.write_text(malformed[invalid_json], encoding="utf-8")
    request = HandoffRequest("prepare-aggregate", BATCH, config_name="block")

    with pytest.raises(
        ValueError,
        match=r"unable to read JSON handoff .*prepare-to-aggregate-handoff\.json",
    ):
        if phase == "stage":
            stage_handoff(state_root=source, destination=destination, request=request)
        else:
            restore_handoff(state_root=destination, source=source, request=request)
    assert not destination.exists()


def test_failed_worker_stages_only_available_members(tmp_path: Path) -> None:
    """Failed worker stages only available members."""
    root, destination = tmp_path / "source", tmp_path / "staged"
    status = worker_aggregate_handoff_path(
        state_root=Path("."), batch_id=BATCH, worker_id="worker-01"
    )
    values = {
        status.as_posix(): json.dumps(
            {
                "batch_id": BATCH,
                "worker_id": "worker-01",
                "conclusion": "failure",
                "failure_reason": "test failure",
            }
        ).encode()
    }
    _write(root, status.as_posix(), values[status.as_posix()])
    _write(root, "worker-01.log", b"partial log")
    stage_handoff(
        state_root=root,
        destination=destination,
        request=HandoffRequest("worker-aggregate", BATCH, worker_id="worker-01"),
    )
    assert _files(destination) == values
    restored = tmp_path / "restored"
    restore_handoff(
        state_root=restored,
        source=destination,
        request=HandoffRequest("worker-aggregate", BATCH, worker_id="worker-01"),
    )
    assert _files(restored) == values


def test_restore_rejects_producer_identity_mismatch(tmp_path: Path) -> None:
    """Restore rejects producer identity mismatch."""
    source = tmp_path / "source"
    _worker_files(source, "worker-01", batch_id="other-batch")
    with pytest.raises(
        ValueError, match="mismatch|invalid prepare worker configuration"
    ):
        restore_handoff(
            state_root=tmp_path / "restored",
            source=source,
            request=HandoffRequest(
                "prepare-worker", BATCH, worker_id="worker-01", config_name="block"
            ),
        )


def test_restore_requires_worker_config_identity(tmp_path: Path) -> None:
    """Worker restore fails closed when the expected config is not supplied."""
    source = tmp_path / "source"
    _worker_files(source, "worker-01")
    restored = tmp_path / "restored"

    with pytest.raises(ValueError, match="config name are required"):
        restore_handoff(
            state_root=restored,
            source=source,
            request=HandoffRequest("prepare-worker", BATCH, worker_id="worker-01"),
        )

    assert not restored.exists()


@pytest.mark.parametrize(
    "runtime_identity",
    [
        {"batch_id": "other-batch", "worker_id": "worker-01", "config_name": "block"},
        {"batch_id": BATCH, "worker_id": "worker-02", "config_name": "block"},
        {"batch_id": BATCH, "worker_id": "", "config_name": "block"},
        {"worker_id": "worker-01", "config_name": "block"},
        {"batch_id": BATCH, "config_name": "block"},
    ],
)
def test_restore_rejects_invalid_runtime_identity_before_copy(
    tmp_path: Path, runtime_identity: dict[str, str]
) -> None:
    """Restore validates the manifest identity before writing it."""
    source = tmp_path / "source"
    _worker_files(source, "worker-01")
    runtime_path = prepare_worker_handoff_path(
        state_root=source, batch_id=BATCH, worker_id="worker-01"
    )
    document = json.loads(runtime_path.read_bytes())
    for field in ("batch_id", "worker_id", "config_name"):
        document.pop(field)
    document.update(runtime_identity)
    runtime_path.write_text(json.dumps(document), encoding="utf-8")
    restored = tmp_path / "restored"
    with pytest.raises(
        ValueError, match="mismatch|invalid prepare worker configuration"
    ):
        restore_handoff(
            state_root=restored,
            source=source,
            request=HandoffRequest(
                "prepare-worker", BATCH, worker_id="worker-01", config_name="block"
            ),
        )
    assert not restored.exists()


def test_restore_requires_worker_input_manifest_before_copy(tmp_path: Path) -> None:
    """Restore rejects an archive without its declared worker manifest."""
    source = tmp_path / "source"
    _worker_files(source, "worker-01")
    runtime_path = prepare_worker_handoff_path(
        state_root=source, batch_id=BATCH, worker_id="worker-01"
    )
    runtime_path.unlink()
    restored = tmp_path / "restored"
    with pytest.raises(
        FileNotFoundError,
        match=r"required handoff member missing: .*prepare-to-worker-01-handoff\.json",
    ):
        restore_handoff(
            state_root=restored,
            source=source,
            request=HandoffRequest(
                "prepare-worker", BATCH, worker_id="worker-01", config_name="block"
            ),
        )
    assert not restored.exists()


@pytest.mark.parametrize(
    "runtime_config",
    [
        pytest.param(
            f"batch_id: {BATCH}\nworker_id: worker-01\nconfig_name: block\n",
            id="yaml",
        ),
        pytest.param(
            f'{{"batch_id":"other-batch","batch_id":"{BATCH}",'
            '"worker_id":"worker-01","config_name":"block"}',
            id="duplicate-identity-key",
        ),
        pytest.param(
            f'{{"batch_id":"{BATCH}","worker_id":"worker-01","config_name":"block",'
            '"runtime_spec":{"cache":{"ttl":1,"ttl":2}}}',
            id="nested-duplicate-key",
        ),
        *[
            pytest.param(
                f'{{"batch_id":"{BATCH}","worker_id":"worker-01","config_name":"block",'
                f'"runtime_spec":{{"cache":{{"ttl":{value}}}}}}}',
                id=value,
            )
            for value in ("NaN", "Infinity", "-Infinity", "1e999", "-1e999")
        ],
    ],
)
def test_restore_rejects_invalid_worker_runtime_json_before_copy(
    tmp_path: Path, runtime_config: str
) -> None:
    """Decode the manifest strictly before writing it."""
    source = tmp_path / "source"
    _worker_files(source, "worker-01")
    runtime_path = prepare_worker_handoff_path(
        state_root=source, batch_id=BATCH, worker_id="worker-01"
    )
    runtime_path.write_text(runtime_config, encoding="utf-8")
    restored = tmp_path / "restored"
    with pytest.raises(ValueError, match="unable to read JSON handoff"):
        restore_handoff(
            state_root=restored,
            source=source,
            request=HandoffRequest(
                "prepare-worker", BATCH, worker_id="worker-01", config_name="block"
            ),
        )
    assert not restored.exists()


def test_restore_rejects_retired_worker_identity_file(tmp_path: Path) -> None:
    """Reject an old two-file archive even when both copies of its IDs match."""
    source = tmp_path / "source"
    _worker_files(source, "worker-01")
    manifest = prepare_worker_handoff_path(
        state_root=source, batch_id=BATCH, worker_id="worker-01"
    )
    manifest.with_name("worker-identity.json").write_text(
        json.dumps({"batch_id": BATCH, "worker_id": "worker-01"}),
        encoding="utf-8",
    )
    restored = tmp_path / "restored"
    with pytest.raises(
        ValueError, match=r"unexpected handoff file: .*worker-identity\.json"
    ):
        restore_handoff(
            state_root=restored,
            source=source,
            request=HandoffRequest(
                "prepare-worker", BATCH, worker_id="worker-01", config_name="block"
            ),
        )
    assert not restored.exists()


def test_restore_rejects_unexpected_member(tmp_path: Path) -> None:
    """Restore rejects unexpected member."""
    source = tmp_path / "source"
    _worker_files(source, "worker-01")
    _write(source, "unexpected.txt", b"unexpected")
    with pytest.raises(ValueError, match="unexpected handoff file"):
        restore_handoff(
            state_root=tmp_path / "restored",
            source=source,
            request=HandoffRequest(
                "prepare-worker", BATCH, worker_id="worker-01", config_name="block"
            ),
        )


def test_restore_rejects_aggregate_config_identity_mismatch(tmp_path: Path) -> None:
    """Restore rejects aggregate config identity mismatch."""
    source = tmp_path / "source"
    _prepare_files(source)
    with pytest.raises(
        ValueError, match="mismatch|invalid prepare worker configuration"
    ):
        restore_handoff(
            state_root=tmp_path / "restored",
            source=source,
            request=HandoffRequest("prepare-aggregate", BATCH, config_name="other"),
        )


def test_restore_rejects_worker_status_identity_mismatch_before_copy(
    tmp_path: Path,
) -> None:
    """Reject a worker status for another batch before restoring members."""
    source = tmp_path / "source"
    status_path = worker_aggregate_handoff_path(
        state_root=source, batch_id=BATCH, worker_id="worker-01"
    )
    status_path.parent.mkdir(parents=True)
    status_path.write_text(
        json.dumps(
            {
                "batch_id": "other-batch",
                "worker_id": "worker-01",
                "conclusion": "failure",
                "failure_reason": "failure",
            }
        ),
        encoding="utf-8",
    )
    restored = tmp_path / "restored"

    with pytest.raises(
        ValueError, match="mismatch|invalid prepare worker configuration"
    ):
        restore_handoff(
            state_root=restored,
            source=source,
            request=HandoffRequest("worker-aggregate", BATCH, worker_id="worker-01"),
        )

    assert not restored.exists()


def test_restore_rejects_unexpected_source_member(tmp_path: Path) -> None:
    """Restore rejects unexpected source member."""
    source = tmp_path / "source"
    _prepare_files(source)
    _write(source, f".workflow_state/batches/{BATCH}/undeclared.json", b"{}")
    with pytest.raises(ValueError, match="unexpected handoff file"):
        restore_handoff(
            state_root=tmp_path / "restored",
            source=source,
            request=HandoffRequest("prepare-aggregate", BATCH, config_name="block"),
        )


def test_prepare_stage_rejects_mismatched_config_batch_id(tmp_path: Path) -> None:
    """Prepare stage rejects mismatched config batch ID."""
    source, destination = tmp_path / "source", tmp_path / "staged"
    _prepare_files(source)
    config = prepare_aggregate_handoff_path(state_root=source, batch_id=BATCH)
    payload = json.loads(config.read_bytes())
    payload["batch_id"] = "other-batch"
    config.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(
        ValueError, match="mismatch|invalid prepare worker configuration"
    ):
        stage_handoff(
            state_root=source,
            destination=destination,
            request=HandoffRequest("prepare-aggregate", BATCH),
        )
    assert not destination.exists()


@pytest.mark.parametrize("config_name", [None, "../block"])
def test_prepare_stage_requires_valid_config_identity(
    tmp_path: Path,
    config_name: str | None,
) -> None:
    """Prepare stage requires valid config identity."""
    source, destination = tmp_path / "source", tmp_path / "staged"
    _prepare_files(source)
    config = prepare_aggregate_handoff_path(state_root=source, batch_id=BATCH)
    payload = json.loads(config.read_bytes())
    if config_name is None:
        payload.pop("config_name")
    else:
        payload["config_name"] = config_name
    config.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(ValueError, match="config_name"):
        stage_handoff(
            state_root=source,
            destination=destination,
            request=HandoffRequest("prepare-aggregate", BATCH),
        )
    assert not destination.exists()
