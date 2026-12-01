"""Fixtures for local pipeline handoff scenarios."""

from pathlib import Path

import pytest

from tests.support.handoff_test_support import prepare_and_download


@pytest.fixture
def prepared_pipeline(tmp_path: Path) -> Path:
    """Build Prepare outputs and restore inputs for Worker and Aggregate."""
    prepare_and_download(tmp_path)
    return tmp_path
