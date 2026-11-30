"""Stage declared inter-job handoffs without reconstructing their paths."""

from __future__ import annotations

import json
import re
import shutil
from dataclasses import dataclass
from pathlib import Path

import yaml

from workflow_pipeline.pipeline_run.paths import HandoffMember, require_path_component
from workflow_pipeline.prepare.prepare_to_aggregate_manifest import (
    load_prepare_aggregate_manifest_for_batch,
    prepare_aggregate_handoff_path,
)
from workflow_pipeline.prepare.prepare_to_worker_manifest import (
    load_prepare_worker_manifest_for_worker,
    prepare_worker_handoff_path,
)
from workflow_pipeline.worker.paths import worker_cache_log_path, worker_log_path
from workflow_pipeline.worker.worker_to_aggregate_manifest import (
    load_worker_aggregate_manifest,
    worker_aggregate_handoff_path,
)


def _check_source_path(root: Path, path: Path) -> None:
    """Reject paths outside the state root and symlinks before accessing their targets."""
    root = root.resolve()
    try:
        relative = path.absolute().relative_to(root)
    except ValueError as exc:
        raise ValueError(f"source path outside state root: {path}") from exc
    cursor = root
    for part in relative.parts:
        cursor = cursor / part
        if cursor.is_symlink():
            raise ValueError(f"symlink in source path: {cursor}")
    if not path.resolve().is_relative_to(root):
        raise ValueError(f"source path outside state root: {path}")


def _check_source_file(root: Path, path: Path) -> None:
    _check_source_path(root, path)
    if not path.is_file():
        raise ValueError(f"source is not a regular file: {path}")


def stage_worker_inputs(
    *, state_root: Path, batch_id: str, worker_ids_json: str, destination: Path
) -> None:
    """Stage every worker's complete input under a separate archive root."""
    require_path_component(batch_id)
    worker_ids = json.loads(worker_ids_json)
    if (
        not isinstance(worker_ids, list)
        or not worker_ids
        or any(not isinstance(w, str) for w in worker_ids)
        or len(set(worker_ids)) != len(worker_ids)
    ):
        raise ValueError("worker IDs must be a nonempty list of distinct strings")
    for worker in worker_ids:
        require_path_component(worker)
        member = _prepare_worker_member(state_root, batch_id, worker)
        _check_source_file(state_root, member.source)
    if destination.exists() and any(destination.iterdir()):
        raise ValueError(f"handoff staging directory is not empty: {destination}")
    for worker in worker_ids:
        _stage_member(
            _prepare_worker_member(state_root, batch_id, worker), destination / worker
        )


def validate_worker_inputs(
    *,
    state_root: Path,
    batch_id: str,
    worker_ids_json: str,
    destination: Path,
    upload_action: Path | None = None,
) -> None:
    """Validate the complete staged worker set before optionally writing upload steps."""
    worker_ids = json.loads(worker_ids_json)
    if (
        not isinstance(worker_ids, list)
        or not worker_ids
        or any(not isinstance(w, str) for w in worker_ids)
        or len(set(worker_ids)) != len(worker_ids)
    ):
        raise ValueError("invalid worker IDs")
    require_path_component(batch_id)
    if {p.name for p in destination.iterdir()} != set(worker_ids):
        raise ValueError("staged worker set differs from configured workers")
    for worker in worker_ids:
        require_path_component(worker)
        root = destination / worker
        expected = {_prepare_worker_member(state_root, batch_id, worker).archive_path}
        actual = {p.relative_to(root) for p in root.rglob("*") if p.is_file()}
        if actual != expected or any(p.is_symlink() for p in root.rglob("*")):
            raise ValueError(f"invalid staged worker files: {worker}")
    if upload_action is not None:
        _write_worker_input_upload_action(
            upload_action, destination, batch_id, worker_ids
        )


def _write_worker_input_upload_action(
    action_path: Path, staging_root: Path, batch_id: str, worker_ids: list[str]
) -> None:
    if not re.fullmatch(r"batch-[0-9]+-attempt-[0-9]+", batch_id) or any(
        not re.fullmatch(r"worker-[0-9]+", worker) for worker in worker_ids
    ):
        raise ValueError("invalid batch or worker ID for artifact upload")
    if re.search(r"[\r\n*?\[\]{}]", staging_root.as_posix()):
        raise ValueError("artifact upload requires a literal worker staging path")
    steps = [
        {
            "name": f"Upload input for {worker}",
            "uses": "actions/upload-artifact@v7",
            "with": {
                "name": f"prepare-to-worker_{worker}_{batch_id}",
                "path": (staging_root / worker).as_posix(),
                "include-hidden-files": "true",
                "if-no-files-found": "error",
            },
        }
        for worker in worker_ids
    ]
    action = {
        "name": "Upload prepared worker inputs",
        "description": "Upload one staged input artifact per configured worker",
        "runs": {"using": "composite", "steps": steps},
    }
    action_path.parent.mkdir(parents=True, exist_ok=True)
    action_path.write_text(yaml.safe_dump(action, sort_keys=False), encoding="utf-8")


@dataclass(frozen=True)
class HandoffRequest:
    """Identify a handoff and the runtime members it requires."""

    handoff: str
    batch_id: str
    worker_id: str | None = None
    config_name: str | None = None


def _validate_archive(source: Path, member: Path) -> None:
    expected = source / member
    if not expected.exists() and not expected.is_symlink():
        raise FileNotFoundError(f"required handoff member missing: {member}")
    if expected.is_symlink() or not expected.is_file():
        raise ValueError(f"handoff file is not a regular file: {expected}")
    for item in source.rglob("*"):
        if item.is_symlink():
            raise ValueError(f"symlink in handoff: {item}")
        if item.is_file() and item != expected:
            raise ValueError(f"unexpected handoff file: {item.relative_to(source)}")
        if not item.is_file() and not item.is_dir():
            raise ValueError(f"invalid handoff entry: {item}")


def _validate_restored_identity(source: Path, *, request: HandoffRequest) -> None:
    handoff, batch_id, worker_id = request.handoff, request.batch_id, request.worker_id
    if handoff == "prepare-worker":
        if worker_id is None or request.config_name is None:
            raise ValueError("worker ID and config name are required")
        load_prepare_worker_manifest_for_worker(
            state_root=source,
            batch_id=batch_id,
            worker_id=worker_id,
            config_name=request.config_name,
        )
    elif handoff == "prepare-aggregate":
        if request.config_name is None:
            raise ValueError("aggregate config name is required")
        load_prepare_aggregate_manifest_for_batch(
            batch_id=batch_id, state_root=source, config_name=request.config_name
        )
    else:
        if handoff != "worker-aggregate" or worker_id is None:
            raise ValueError("invalid worker handoff or missing worker ID")
        load_worker_aggregate_manifest(
            worker_aggregate_handoff_path(
                batch_id=batch_id, worker_id=worker_id, state_root=source
            ),
            batch_id=batch_id,
            worker_id=worker_id,
        )


def restore_handoff(
    *,
    state_root: Path,
    source: Path,
    request: HandoffRequest,
) -> None:
    """Restore declared members from an extracted archive into canonical locations."""
    member = _handoff_member(state_root, request)
    _validate_archive(source, member.archive_path)
    _validate_restored_identity(source, request=request)
    _stage_member(
        HandoffMember(source / member.archive_path, member.archive_path), state_root
    )


def worker_diagnostic_path(
    *, state_root: Path, batch_id: str, worker_id: str, kind: str
) -> Path:
    """Return a declared worker diagnostic producer path."""
    require_path_component(batch_id)
    require_path_component(worker_id)
    paths = {"cache-log": worker_cache_log_path, "worker-log": worker_log_path}
    return paths[kind](state_root, batch_id=batch_id, worker_id=worker_id)


def _prepare_worker_member(
    state_root: Path, batch_id: str, worker_id: str
) -> HandoffMember:
    path = prepare_worker_handoff_path(
        batch_id=batch_id, worker_id=worker_id, state_root=state_root
    )
    return HandoffMember(path, path.relative_to(state_root))


def _prepare_aggregate_member(state_root: Path, batch_id: str) -> HandoffMember:
    path = prepare_aggregate_handoff_path(batch_id=batch_id, state_root=state_root)
    return HandoffMember(path, path.relative_to(state_root))


def _worker_aggregate_member(
    state_root: Path, batch_id: str, worker_id: str
) -> HandoffMember:
    path = worker_aggregate_handoff_path(
        batch_id=batch_id, worker_id=worker_id, state_root=state_root
    )
    return HandoffMember(path, path.relative_to(state_root))


def _handoff_member(state_root: Path, request: HandoffRequest) -> HandoffMember:
    batch_id, worker_id = request.batch_id, request.worker_id
    if request.handoff == "prepare-aggregate":
        return _prepare_aggregate_member(state_root, batch_id)
    if request.handoff == "prepare-worker" and worker_id is not None:
        return _prepare_worker_member(state_root, batch_id, worker_id)
    if request.handoff == "worker-aggregate" and worker_id is not None:
        return _worker_aggregate_member(state_root, batch_id, worker_id)
    raise ValueError(f"invalid handoff or missing worker ID: {request.handoff!r}")


def stage_handoff(
    *,
    state_root: Path,
    destination: Path,
    request: HandoffRequest,
) -> list[str]:
    """Copy the required result into an empty archive staging root."""
    if request.handoff not in {"prepare-aggregate", "worker-aggregate"}:
        raise ValueError(f"invalid result handoff: {request.handoff!r}")
    member = _handoff_member(state_root, request)
    _check_source_path(state_root, member.source)
    if not member.source.exists():
        raise FileNotFoundError(f"required handoff member missing: {member.source}")
    if not member.source.is_file():
        raise ValueError(f"source is not a regular file: {member.source}")
    if request.handoff == "prepare-aggregate":
        load_prepare_aggregate_manifest_for_batch(
            batch_id=request.batch_id,
            state_root=state_root,
            config_name=request.config_name,
        )
    if destination.exists() and any(destination.iterdir()):
        raise ValueError(f"handoff staging directory is not empty: {destination}")
    _stage_member(member, destination)
    return [member.archive_path.as_posix()]


def _stage_member(member: HandoffMember, destination: Path) -> None:
    target = destination / member.archive_path
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(member.source, target)
