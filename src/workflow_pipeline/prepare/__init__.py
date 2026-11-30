"""Prepare-step owners for workflow batch input planning."""

from __future__ import annotations

from importlib import import_module
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from workflow_pipeline.prepare.assignment import (
        PreparedBatchPlanningInputs,
        PreparedWorkerManifest,
        WorkerAssignmentPlanner,
    )
    from workflow_pipeline.prepare.batch_writer import (
        PreparedBatch,
        PreparedBatchWriter,
        prepare_batch,
        write_prepared_batch,
    )
    from workflow_pipeline.prepare.models import (
        MANUALLY_ADDED_SOURCE_ID,
        MANUALLY_SELECTED_FOR_FILTERED_SOURCE_ID,
        PreparedInputSet,
        PreparedManualRouting,
        PreparedRootPlan,
    )
    from workflow_pipeline.prepare.planner import PreparationPlanner

_EXPORT_MODULES = {
    "MANUALLY_ADDED_SOURCE_ID": "workflow_pipeline.prepare.models",
    "MANUALLY_SELECTED_FOR_FILTERED_SOURCE_ID": "workflow_pipeline.prepare.models",
    "PreparedBatch": "workflow_pipeline.prepare.batch_writer",
    "PreparedBatchPlanningInputs": "workflow_pipeline.prepare.assignment",
    "PreparedBatchWriter": "workflow_pipeline.prepare.batch_writer",
    "PreparedWorkerManifest": "workflow_pipeline.prepare.assignment",
    "PreparationPlanner": "workflow_pipeline.prepare.planner",
    "PreparedInputSet": "workflow_pipeline.prepare.models",
    "PreparedManualRouting": "workflow_pipeline.prepare.models",
    "PreparedRootPlan": "workflow_pipeline.prepare.models",
    "WorkerAssignmentPlanner": "workflow_pipeline.prepare.assignment",
    "prepare_batch": "workflow_pipeline.prepare.batch_writer",
    "write_prepared_batch": "workflow_pipeline.prepare.batch_writer",
}

__all__ = [
    "MANUALLY_ADDED_SOURCE_ID",
    "MANUALLY_SELECTED_FOR_FILTERED_SOURCE_ID",
    "PreparedBatch",
    "PreparedBatchPlanningInputs",
    "PreparedBatchWriter",
    "PreparedWorkerManifest",
    "PreparationPlanner",
    "PreparedInputSet",
    "PreparedManualRouting",
    "PreparedRootPlan",
    "WorkerAssignmentPlanner",
    "prepare_batch",
    "write_prepared_batch",
]


def __getattr__(name: str) -> Any:
    """Load curated prepare-package exports only when callers request them."""
    module_name = _EXPORT_MODULES.get(name)
    if module_name is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    value = getattr(import_module(module_name), name)
    globals()[name] = value
    return value
