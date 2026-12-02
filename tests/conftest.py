"""Fixtures shared across the domain pipeline test suites."""

from pathlib import Path

import pytest

from tests.support.public_suffix_test_support import TEST_PSL


@pytest.fixture(scope="session", name="public_suffix_cache")
def build_public_suffix_cache(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Seed a deterministic PSL cache for repository tests."""
    root = tmp_path_factory.mktemp("public-suffix-cache")
    directory = root / "workflow-pipeline"
    directory.mkdir()
    (directory / "public_suffix_list.dat").write_text(TEST_PSL, encoding="utf-8")
    return root


@pytest.fixture(autouse=True)
def use_fixture_public_suffix_cache(
    monkeypatch: pytest.MonkeyPatch, public_suffix_cache: Path,
) -> None:
    """Point the runtime at the test session PSL cache."""
    monkeypatch.setenv("XDG_CACHE_HOME", str(public_suffix_cache))


@pytest.fixture(scope="session")
def project_root(pytestconfig: pytest.Config) -> Path:
    """Return the repository containing the CLI, workflow, and fixture configs."""
    return pytestconfig.rootpath
