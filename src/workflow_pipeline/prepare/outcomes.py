"""Route codes and reasons defined by Prepare."""

from collections.abc import Mapping
from types import MappingProxyType


INPUT_VALIDATION_TO_REVIEW_PUBLIC_SUFFIX = "input_validation_to_review_public_suffix"
MANUALLY_SELECTED_FOR_FILTERED_TO_REVIEW_NOT_IN_SOURCES = (
    "manually_selected_for_filtered_to_review_not_in_sources"
)

PREPARE_ROUTE_REASONS: Mapping[str, str] = MappingProxyType(
    {
        INPUT_VALIDATION_TO_REVIEW_PUBLIC_SUFFIX: (
            "input is a public suffix rather than a registrable host"
        ),
        MANUALLY_SELECTED_FOR_FILTERED_TO_REVIEW_NOT_IN_SOURCES: (
            "manually selected entry was not present in any configured source"
        ),
    }
)
