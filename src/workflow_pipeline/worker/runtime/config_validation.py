"""Runtime payload validation for worker-local execution."""

from __future__ import annotations

from typing import Any

from pydantic import ValidationError

from workflow_pipeline.worker.runtime.stage_concurrency import (
    RuntimeStageConcurrencyAdaptiveConfig,
    RuntimeStageConcurrencyMinimums,
)

RUNTIME_KEYS = frozenset({"stage_concurrency"})
STAGE_CONCURRENCY_KEYS = frozenset({"minimums", "adaptive"})
STAGE_CONCURRENCY_MINIMUM_KEYS = frozenset(RuntimeStageConcurrencyMinimums.model_fields)
STAGE_CONCURRENCY_ADAPTIVE_KEYS = frozenset(RuntimeStageConcurrencyAdaptiveConfig.model_fields)
CACHE_KEYS = frozenset({"cache_file"})
WORKER_RUNTIME_PAYLOAD_KEYS = frozenset({"config_name", "cache", "runtime"})


def mapping_payload(value: Any, *, path: str) -> dict[str, Any]:
    """Return a mapping payload or raise a path-specific validation error."""
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError(f"{path} must be a mapping")
    return dict(value)


def require_exact_keys(
    payload: dict[str, Any],
    *,
    expected_keys: frozenset[str],
    path: str,
) -> None:
    """Require a closed mapping at one worker runtime boundary."""
    if set(payload) != expected_keys:
        missing = sorted(expected_keys - set(payload))
        unknown = sorted(set(payload) - expected_keys)
        raise ValueError(f"{path} fields mismatch: missing={missing} unknown={unknown}")


def validate_worker_runtime_payload(
    config: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Validate the source-blind payload and return its cache and concurrency sections."""
    if not isinstance(config, dict):
        raise ValueError("worker runtime payload must be a mapping")
    if set(config) != WORKER_RUNTIME_PAYLOAD_KEYS:
        missing = sorted(WORKER_RUNTIME_PAYLOAD_KEYS - set(config))
        unknown = sorted(set(config) - WORKER_RUNTIME_PAYLOAD_KEYS)
        raise ValueError(
            "worker runtime payload fields mismatch: "
            f"missing={missing} unknown={unknown}"
        )
    config_name = config["config_name"]
    if not isinstance(config_name, str) or not config_name.strip():
        raise ValueError("worker runtime payload config_name must be a nonempty string")

    cache = mapping_payload(config["cache"], path="cache")
    require_exact_keys(cache, expected_keys=CACHE_KEYS, path="cache")
    runtime = mapping_payload(config["runtime"], path="runtime")
    require_exact_keys(runtime, expected_keys=RUNTIME_KEYS, path="runtime")
    stage_concurrency = mapping_payload(
        runtime["stage_concurrency"], path="runtime.stage_concurrency"
    )
    require_exact_keys(
        stage_concurrency,
        expected_keys=STAGE_CONCURRENCY_KEYS,
        path="runtime.stage_concurrency",
    )
    minimums = mapping_payload(
        stage_concurrency["minimums"], path="runtime.stage_concurrency.minimums"
    )
    require_exact_keys(
        minimums,
        expected_keys=STAGE_CONCURRENCY_MINIMUM_KEYS,
        path="runtime.stage_concurrency.minimums",
    )
    try:
        validated_minimums = RuntimeStageConcurrencyMinimums.model_validate(minimums, strict=True)
    except ValidationError as exc:
        error = exc.errors()[0]
        field = ".".join(str(part) for part in error["loc"])
        raise ValueError(
            f"runtime.stage_concurrency.minimums.{field}: {error['msg']}"
        ) from exc
    adaptive = mapping_payload(
        stage_concurrency["adaptive"], path="runtime.stage_concurrency.adaptive"
    )
    require_exact_keys(
        adaptive,
        expected_keys=STAGE_CONCURRENCY_ADAPTIVE_KEYS,
        path="runtime.stage_concurrency.adaptive",
    )
    if not str(cache["cache_file"]).strip():
        raise ValueError("cache.cache_file is required")
    return cache, {"minimums": validated_minimums.model_dump(), "adaptive": adaptive}
