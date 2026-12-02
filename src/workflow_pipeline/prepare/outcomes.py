"""Route codes and reasons defined by Prepare and its handoff contract."""

from collections.abc import Mapping
from types import MappingProxyType

from workflow_pipeline.worker import outcomes as worker_outcomes

INPUT_VALIDATION_TO_REVIEW_PUBLIC_SUFFIX = "input_validation_to_review_public_suffix"

PREPARE_ROUTE_REASONS: Mapping[str, str] = MappingProxyType(
    {
        INPUT_VALIDATION_TO_REVIEW_PUBLIC_SUFFIX: (
            "input is a public suffix rather than a registrable host"
        ),
        worker_outcomes.MANUALLY_SELECTED_FOR_FILTERED_TO_REVIEW_NOT_IN_SOURCES: (
            worker_outcomes.WORKER_TERMINAL_OUTCOMES[
                worker_outcomes.MANUALLY_SELECTED_FOR_FILTERED_TO_REVIEW_NOT_IN_SOURCES
            ][1]
        ),
    }
)

__all__ = [
    "INPUT_VALIDATION_TO_REVIEW_PUBLIC_SUFFIX",
    "PREPARE_ROUTE_REASONS",
]
