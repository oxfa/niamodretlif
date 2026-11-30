"""Executable entrypoint for one configured pipeline run."""

from __future__ import annotations

from workflow_pipeline.pipeline_run.commands import main

if __name__ == "__main__":
    raise SystemExit(main())
