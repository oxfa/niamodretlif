"""Stage declared inter-job handoffs without reconstructing their paths."""

from __future__ import annotations

import json
import re
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path

import yaml

from workflow_pipeline.config_namespace import CONFIG_NAMESPACE_PATTERN
from workflow_pipeline.handoff_io import read_strict_json, read_yaml
from workflow_pipeline.prepare.source_items import SourceItemHandoff

from workflow_pipeline.paths import HandoffMember, PathLayout


def _identity(value: str) -> str:
    if not value or value in {".", ".."} or Path(value).name != value:
        raise ValueError(f"invalid handoff identity: {value!r}")
    return value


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
    _identity(batch_id)
    worker_ids = json.loads(worker_ids_json)
    if (
        not isinstance(worker_ids, list)
        or not worker_ids
        or any(not isinstance(w, str) for w in worker_ids)
        or len(set(worker_ids)) != len(worker_ids)
    ):
        raise ValueError("worker IDs must be a nonempty list of distinct strings")
    layout = PathLayout(state_root)
    for worker in worker_ids:
        _identity(worker)
        members = layout.prepare_to_worker.members(batch_id=batch_id, worker_id=worker)
        for member in members:
            _check_source_file(state_root, member.source)
    if destination.exists() and any(destination.iterdir()):
        raise ValueError(f"handoff staging directory is not empty: {destination}")
    for worker in worker_ids:
        for member in layout.prepare_to_worker.members(batch_id=batch_id, worker_id=worker):
            _stage_member(member, destination / worker)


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
    _identity(batch_id)
    if {p.name for p in destination.iterdir()} != set(worker_ids):
        raise ValueError("staged worker set differs from configured workers")
    layout = PathLayout(state_root)
    for worker in worker_ids:
        _identity(worker)
        root = destination / worker
        expected = {
            m.archive_path
            for m in layout.prepare_to_worker.members(batch_id=batch_id, worker_id=worker)
        }
        actual = {p.relative_to(root) for p in root.rglob("*") if p.is_file()}
        if actual != expected or any(p.is_symlink() for p in root.rglob("*")):
            raise ValueError(f"invalid staged worker files: {worker}")
    if upload_action is not None:
        _write_worker_input_upload_action(upload_action, destination, batch_id, worker_ids)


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


def _validate_identity(
    path: Path,
    payload: object,
    *,
    batch_id: str,
    worker_id: str | None = None,
    config_name: str | None = None,
) -> None:
    if not isinstance(payload, dict):
        raise ValueError(f"handoff identity mismatch: {path}")
    if (
        payload.get("batch_id") != batch_id
        or (worker_id is not None and payload.get("worker_id") != worker_id)
        or (config_name is not None and payload.get("config_name") != config_name)
    ):
        raise ValueError(f"handoff identity mismatch: {path}")


def _validate_prepare_aggregate_identity(
    path: Path, *, batch_id: str, config_name: str | None
) -> None:
    payload = read_yaml(path)
    _validate_identity(path, payload, batch_id=batch_id, config_name=config_name)
    namespace = payload.get("config_name")
    if not isinstance(namespace, str) or not CONFIG_NAMESPACE_PATTERN.fullmatch(
        namespace
    ):
        raise ValueError(f"invalid prepare aggregate config name: {path}")


def _source_paths(root: Path, *, batch_id: str) -> tuple[Path, Path, Path]:
    paths = PathLayout(root).workflow_state
    return (
        paths.batch_source_items_path(batch_id=batch_id),
        paths.batch_source_item_index_path(batch_id=batch_id),
        paths.batch_source_item_diagnostics_path(batch_id=batch_id),
    )


def _validate_sources(root: Path, *, batch_id: str) -> None:
    items, index, diagnostics = _source_paths(root, batch_id=batch_id)
    for path in (items, index, diagnostics):
        _check_source_file(root, path)
    SourceItemHandoff.load(
        batch_id=batch_id,
        items_path=items,
        index_path=index,
        diagnostics_path=diagnostics,
    )


@dataclass(frozen=True)
class HandoffRequest:
    """Identify a handoff and the runtime members it requires."""

    handoff: str
    batch_id: str
    worker_id: str | None = None
    require_runtime: bool = False
    config_name: str | None = None



def _validate_archive(source: Path, *, handoff: str, members: tuple[HandoffMember, ...]) -> None:
    if handoff in {"prepare-worker", "prepare-aggregate"}:
        for member in members:
            item = source / member.archive_path
            if item.is_symlink():
                raise ValueError(f"symlink in handoff: {item}")
            if item.exists() and not item.is_file():
                raise ValueError(f"handoff file is not a regular file: {item}")
        declared = {member.archive_path for member in members}
        for item in source.rglob("*"):
            if item.is_symlink():
                raise ValueError(f"symlink in handoff: {item}")
            if item.is_file():
                relative = item.relative_to(source)
                if relative not in declared:
                    raise ValueError(f"unexpected handoff file: {relative}")
            elif not item.is_dir():
                raise ValueError(f"invalid handoff entry: {item}")


def _validate_worker_input_identity(
    source: Path, *, state_root: Path, layout: PathLayout, request: HandoffRequest
) -> None:
    state = layout.workflow_state
    batch_id, worker_id = request.batch_id, request.worker_id
    if worker_id is None:
        raise ValueError("worker ID is required for worker handoff")
    if request.config_name is None:
        raise ValueError("worker config name is required")
    runtime_path = state.prepare_worker_config_path(batch_id=batch_id, worker_id=worker_id)
    archived_runtime = source / runtime_path.relative_to(state_root)
    try:
        runtime = read_strict_json(archived_runtime)
    except ValueError as exc:
        raise ValueError(f"handoff identity mismatch: {archived_runtime}") from exc
    _validate_identity(
        archived_runtime,
        runtime,
        batch_id=batch_id,
        worker_id=worker_id,
        config_name=request.config_name,
    )
    identity_path = state.prepare_worker_identity_path(
        batch_id=batch_id, worker_id=worker_id
    )
    archived_identity = source / identity_path.relative_to(state_root)
    try:
        identity = read_strict_json(archived_identity)
    except ValueError as exc:
        raise ValueError(f"handoff identity mismatch: {identity_path}") from exc
    if identity != {"batch_id": batch_id, "worker_id": worker_id}:
        raise ValueError(f"handoff identity mismatch: {identity_path}")


def _validate_restored_identity(
    source: Path, *, state_root: Path, layout: PathLayout, request: HandoffRequest
) -> None:
    state = layout.workflow_state
    handoff, batch_id, worker_id = request.handoff, request.batch_id, request.worker_id
    if handoff == "prepare-worker":
        _validate_worker_input_identity(
            source, state_root=state_root, layout=layout, request=request
        )
    elif handoff == "prepare-aggregate":
        if request.config_name is None:
            raise ValueError("aggregate config name is required")
        identity_path = state.prepare_aggregate_config_path(batch_id=batch_id)
        archived_identity = source / identity_path.relative_to(state_root)
        _validate_prepare_aggregate_identity(
            archived_identity,
            batch_id=batch_id,
            config_name=request.config_name,
        )
        _validate_sources(source, batch_id=batch_id)
    else:
        if handoff != "worker-aggregate" or worker_id is None:
            raise ValueError("invalid worker handoff or missing worker ID")
        for identity_path in (
            state.worker_aggregate_manifest_path(batch_id=batch_id, worker_id=worker_id),
            state.worker_status_path(batch_id=batch_id, worker_id=worker_id),
        ):
            archived = source / identity_path.relative_to(state_root)
            if archived.exists():
                _validate_identity(
                    archived, read_yaml(archived), batch_id=batch_id, worker_id=worker_id
                )


def restore_handoff(
    *,
    state_root: Path,
    source: Path,
    request: HandoffRequest,
) -> None:
    """Restore declared members from an extracted archive into canonical locations."""
    handoff, batch_id, worker_id = request.handoff, request.batch_id, request.worker_id
    _identity(batch_id)
    layout = PathLayout(state_root)
    if handoff == "prepare-worker" and worker_id is not None:
        _identity(worker_id)
        members = layout.prepare_to_worker.members(batch_id=batch_id, worker_id=worker_id)
        required = members
    elif handoff == "prepare-aggregate":
        members = layout.prepare_to_aggregator.members(batch_id=batch_id)
        required = tuple(member for member in members if member.required)
    elif handoff == "worker-aggregate" and worker_id is not None:
        _identity(worker_id)
        members = layout.worker_to_aggregator.members(batch_id=batch_id, worker_id=worker_id)
        required = ()
    else:
        raise ValueError("invalid handoff")
    for member in required:
        if not (source / member.archive_path).exists():
            raise FileNotFoundError(f"required handoff member missing: {member.archive_path}")
    _validate_archive(source, handoff=handoff, members=members)
    _validate_restored_identity(source, state_root=state_root, layout=layout, request=request)
    for member in members:
        archived = source / member.archive_path
        if archived.exists():
            _stage_member(HandoffMember(archived, member.archive_path), state_root)


def worker_diagnostic_path(*, state_root: Path, batch_id: str, worker_id: str, kind: str) -> Path:
    """Return a declared worker diagnostic producer path."""
    _identity(batch_id)
    _identity(worker_id)
    return PathLayout(state_root).worker_to_aggregator.diagnostic_member(
        batch_id=batch_id, worker_id=worker_id, kind=kind
    ).source


def export_diagnostic(
    *, archive: Path, destination: Path, request: HandoffRequest, kind: str
) -> None:
    """Copy a declared diagnostic from a handoff, rendering YAML as JSON when needed."""
    _identity(request.batch_id)
    layout = PathLayout(Path("."))
    if request.handoff == "prepare-aggregate":
        member = layout.prepare_to_aggregator.diagnostic_member(
            batch_id=request.batch_id, kind=kind
        )
    elif request.handoff == "worker-aggregate" and request.worker_id is not None:
        _identity(request.worker_id)
        member = layout.worker_to_aggregator.diagnostic_member(
            batch_id=request.batch_id, worker_id=request.worker_id, kind=kind
        )
    else:
        raise ValueError("invalid diagnostic handoff or missing worker ID")
    source = archive / member.archive_path
    if not source.is_file():
        print(f"aggregate artifact optional file missing: {source}")
        return
    destination.parent.mkdir(parents=True, exist_ok=True)
    if source.suffix == ".yaml":
        destination.write_text(
            json.dumps(read_yaml(source), indent=2, sort_keys=True)
            + "\n", encoding="utf-8"
        )
    else:
        shutil.copy2(source, destination)


def _verified_prepare_members(
    state_root: Path, layout: PathLayout, request: HandoffRequest,
    members: tuple[HandoffMember, ...],
) -> tuple[HandoffMember, ...]:
    if request.require_runtime:
        config = layout.workflow_state.prepare_aggregate_config_path(
            batch_id=request.batch_id
        )
        _validate_prepare_aggregate_identity(
            config,
            batch_id=request.batch_id,
            config_name=request.config_name,
        )
    try:
        _validate_sources(state_root, batch_id=request.batch_id)
    except (ValueError, OSError, UnicodeError) as exc:
        if request.require_runtime:
            raise
        source_paths = set(_source_paths(state_root, batch_id=request.batch_id))
        members = tuple(
            member for member in members if member.source not in source_paths
        )
        print(f"Skipping unverified source items: {exc}", file=sys.stderr)
    return members


def stage_handoff(
    *,
    state_root: Path,
    destination: Path,
    request: HandoffRequest,
) -> list[str]:
    """Copy available declared members into an empty archive staging root."""
    _identity(request.batch_id)
    layout = PathLayout(state_root)
    if request.handoff == "prepare-aggregate":
        members = layout.prepare_to_aggregator.members(batch_id=request.batch_id)
        required = (
            tuple(member for member in members if member.required)
            if request.require_runtime
            else ()
        )
    elif request.handoff == "worker-aggregate" and request.worker_id is not None:
        _identity(request.worker_id)
        members = layout.worker_to_aggregator.members(
            batch_id=request.batch_id, worker_id=request.worker_id
        )
        required = ()
    else:
        raise ValueError(f"invalid handoff or missing worker ID: {request.handoff!r}")
    for member in required:
        _check_source_path(state_root, member.source)
        if not member.source.exists():
            raise FileNotFoundError(f"required handoff member missing: {member.source}")
        _check_source_file(state_root, member.source)
    if request.handoff == "prepare-aggregate":
        members = _verified_prepare_members(state_root, layout, request, members)
    if destination.exists() and any(destination.iterdir()):
        raise ValueError(f"handoff staging directory is not empty: {destination}")
    destination.mkdir(parents=True, exist_ok=True)
    staged: list[str] = []
    for member in members:
        try:
            _check_source_path(state_root, member.source)
            if not member.source.exists():
                continue
            _check_source_file(state_root, member.source)
        except (ValueError, OSError) as exc:
            if member in required:
                raise
            print(
                f"Skipping invalid optional handoff member {member.source}: {exc}",
                file=sys.stderr,
            )
            continue
        if _stage_member(member, destination):
            staged.append(str(member.archive_path))
    return staged


def _stage_member(member: HandoffMember, destination: Path) -> bool:
    target = destination / member.archive_path
    target.parent.mkdir(parents=True, exist_ok=True)
    if member.source.suffix == ".json" and target.suffix == ".yaml":
        try:
            payload = json.loads(member.source.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            print(f"Skipping invalid optional diagnostic {member.source}: {exc}", file=sys.stderr)
            return False
        target.write_text(
            yaml.safe_dump(payload, sort_keys=True, default_flow_style=False, explicit_start=True),
            encoding="utf-8",
        )
    else:
        shutil.copy2(member.source, target)
    return True
