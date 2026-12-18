"""Runner-facing command dispatch for one configured pipeline run."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from workflow_pipeline.aggregate.runner import AggregateRunner
from workflow_pipeline.pipeline_run.cli import (
    add_arguments,
    add_log_level_argument,
    configure_command_logging,
    configure_process_logging,
    print_json,
)
from workflow_pipeline.pipeline_run.settings import default_worker_ids
from workflow_pipeline.prepare.run_writer import PreparedRunWriter
from workflow_pipeline.prepare.pipeline_config import config_namespace_from_path
from workflow_pipeline.worker.runtime.runner import WorkerRunRequest, run_worker


def _handle_prepare(args: argparse.Namespace) -> int:
    configure_process_logging("info")
    worker_ids = default_worker_ids(args.worker_count)
    assignment_paths, aggregate_handoff_path = PreparedRunWriter().prepare_run(
        config_path=args.config,
        handoff_output=args.prepare_to_aggregate_handoff,
        assignments_dir=args.prepare_to_worker_handoffs_dir,
        worker_ids=worker_ids,
    )
    print_json(
        {
            "committed_paths": sorted([*assignment_paths.values(), aggregate_handoff_path]),
            "config_name": config_namespace_from_path(args.config),
            "prepare_to_aggregate_handoff_path": aggregate_handoff_path,
            "expected_workers": list(assignment_paths),
            "prepare_to_worker_handoff_paths": assignment_paths,
        }
    )
    return 0


def _handle_worker(args: argparse.Namespace) -> int:
    configure_process_logging(args.log_level)
    payload = run_worker(
        WorkerRunRequest(
            assignment=args.prepare_to_worker_handoff,
            result_output=args.worker_to_aggregate_handoff,
            worker_cache=args.worker_cache,
            max_runtime_seconds=args.max_runtime_seconds,
        )
    )
    print_json(payload)
    return 0 if payload["overall_conclusion"] == "success" else 1


def _handle_aggregate(args: argparse.Namespace) -> int:
    configure_command_logging(args.log_level)
    payload = AggregateRunner().run(
        prepare_handoff=args.prepare_to_aggregate_handoff,
        worker_handoffs_dir=args.worker_handoffs_dir,
        output_root=args.publish_output_dir,
        cache_output=args.merged_worker_cache_path,
    )
    print_json(payload)
    return 0 if payload.get("state") == "aggregated" else 1


def _add_stage_subcommands(subparsers: Any) -> None:
    prepare_parser = subparsers.add_parser("prepare")
    prepare_parser.add_argument(
        "--config", type=Path, required=True,
        help="Pipeline config file. Relative local inputs in the config use the working directory.",
    )
    prepare_parser.add_argument("--prepare-to-aggregate-handoff", type=Path, required=True)
    prepare_parser.add_argument("--prepare-to-worker-handoffs-dir", type=Path, required=True)
    prepare_parser.add_argument("--worker-count", type=int, required=True)

    worker_parser = subparsers.add_parser("worker")
    worker_parser.add_argument("--prepare-to-worker-handoff", type=Path, required=True)
    worker_parser.add_argument("--worker-to-aggregate-handoff", type=Path, required=True)
    worker_parser.add_argument(
        "--worker-cache", type=Path, required=True, help="Writable Worker SQLite cache"
    )
    add_arguments(
        worker_parser,
        [
            (
                "--log-level",
                {
                    "choices": ["warning", "info", "debug"],
                    "default": "warning",
                },
            ),
            ("--max-runtime-seconds", {"type": float, "default": None}),
        ],
    )

    aggregate_parser = subparsers.add_parser("aggregate", allow_abbrev=False)
    aggregate_parser.add_argument("--prepare-to-aggregate-handoff", type=Path, required=True)
    aggregate_parser.add_argument("--worker-handoffs-dir", type=Path, required=True)
    aggregate_parser.add_argument("--publish-output-dir", type=Path, required=True)
    aggregate_parser.add_argument(
        "--merged-worker-cache-path", type=Path, required=True,
        help="Output path for a new SQLite database merged from Worker snapshots.",
    )
    add_log_level_argument(aggregate_parser)


def build_parser() -> argparse.ArgumentParser:
    """Build the pipeline-run command parser."""
    parser = argparse.ArgumentParser(description="Workflow pipeline run commands")
    subparsers = parser.add_subparsers(dest="command", required=True)
    _add_stage_subcommands(subparsers)
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the pipeline-run command dispatcher."""
    parser = build_parser()
    args = parser.parse_args(argv)
    handlers = {
        "prepare": _handle_prepare,
        "worker": _handle_worker,
        "aggregate": _handle_aggregate,
    }
    return handlers[args.command](args)


if __name__ == "__main__":
    raise SystemExit(main())
