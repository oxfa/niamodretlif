"""Argument, logging, and output conventions shared by pipeline entry points."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from typing import Any


def print_json(payload: dict[str, Any]) -> None:
    """Print one formatted JSON result to stdout."""
    print(json.dumps(payload, indent=2, sort_keys=True))


def configure_process_logging(log_level: str) -> None:
    """Configure command logging to stderr."""
    level_name = str(log_level).upper()
    level = getattr(logging, level_name, None)
    if not isinstance(level, int):
        raise ValueError(f"unsupported log level: {log_level!r}")
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
        stream=sys.stderr,
        force=True,
    )


def configure_command_logging(log_level: str | None) -> None:
    """Configure logging when the caller specifies a level."""
    if log_level is None:
        return
    configure_process_logging(log_level)


def add_arguments(
    parser: argparse.ArgumentParser,
    arguments: list[tuple[str, dict[str, Any]]],
) -> None:
    """Register the argument specifications on the parser."""
    for name, kwargs in arguments:
        parser.add_argument(name, **kwargs)


def add_log_level_argument(parser: argparse.ArgumentParser) -> None:
    """Add the shared log-level option."""
    parser.add_argument(
        "--log-level",
        choices=["warning", "info", "debug"],
        default="warning",
    )
