"""Fixtures shared across the domain pipeline test suites."""

from pathlib import Path

import pytest


@pytest.fixture(scope="session")
def project_root(pytestconfig: pytest.Config) -> Path:
    """Return the repository containing the CLI, workflow, and fixture configs."""
    return pytestconfig.rootpath
