"""Run offline workflow shell steps with the same shell arguments as their callers."""

from __future__ import annotations

import subprocess
from collections.abc import Mapping
from pathlib import Path


def run_bash_step(
    script: str, *, cwd: Path, env: Mapping[str, str], flags: tuple[str, ...],
) -> subprocess.CompletedProcess[str]:
    """Capture a Bash step's outputs and status for inspection."""
    return subprocess.run(
        ["bash", *flags, "-c", script],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
