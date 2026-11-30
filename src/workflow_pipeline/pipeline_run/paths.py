"""Object-owned path derivation for pipeline artifacts."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

PUBLISH_WORKTREE_DIR = Path(".publish_worktree")
WORKFLOW_STATE_DIR = Path(".workflow_state")
DEBUG_ARTIFACTS_DIR = Path(".debug_artifacts")


@dataclass(frozen=True)
class OutputPathLayout:
    """Derive publish-output and debug-artifact paths for one workspace."""

    workspace_root: Path

    def publish_worktree_root(self) -> Path:
        """Return the dedicated publish worktree root."""
        return self.workspace_root / PUBLISH_WORKTREE_DIR

    def debug_artifacts_root(self) -> Path:
        """Return the debug-artifact root."""
        return self.workspace_root / DEBUG_ARTIFACTS_DIR


@dataclass(frozen=True)
class WorkflowStatePathLayout:
    """Derive workflow-state paths for one workspace."""

    workspace_root: Path

    def workflow_state_root(self) -> Path:
        """Return the workflow-internal state root."""
        return self.workspace_root / WORKFLOW_STATE_DIR

    def runtime_cache_path(self) -> Path:
        """Return the shared runtime cache path."""
        return self.workflow_state_root() / "runtime" / "cache" / "check-cache.sqlite3"

    def batch_root(self, *, batch_id: str) -> Path:
        """Return the workflow-state root for one prepared batch."""
        return self.workflow_state_root() / "batches" / batch_id

    def worker_result_batch_root(self, *, batch_id: str) -> Path:
        """Return the worker result batch root."""
        return self.workflow_state_root() / "worker-results" / batch_id

    def worker_state_batch_root(self, *, batch_id: str) -> Path:
        """Return the workflow-state root for worker execution artifacts."""
        return self.workflow_state_root() / "workers" / batch_id

    def aggregate_marker_root(self, *, batch_id: str) -> Path:
        """Return the workflow-state root for aggregate markers."""
        return self.workflow_state_root() / "aggregate" / batch_id

    def aggregate_failed_marker_path(self, *, batch_id: str) -> Path:
        """Return the workflow-state aggregate failed-marker path."""
        return self.aggregate_marker_root(batch_id=batch_id) / "failed.json"


@dataclass(frozen=True)
class HandoffMember:
    """A local source and its canonical archive-relative destination."""

    source: Path
    archive_path: Path


@dataclass(frozen=True)
class PathLayout:
    """Workspace-root owner for all pipeline path derivation."""

    workspace_root: Path

    @property
    def workflow_state(self) -> WorkflowStatePathLayout:
        """Return workflow-state path derivation."""
        return WorkflowStatePathLayout(self.workspace_root)

    @property
    def output(self) -> OutputPathLayout:
        """Return publish/debug path derivation."""
        return OutputPathLayout(self.workspace_root)


def require_path_component(value: str) -> str:
    """Require an identity that can be placed directly in a workspace path."""
    if not value or value in {".", ".."} or Path(value).name != value:
        raise ValueError(f"invalid handoff identity: {value!r}")
    return value
