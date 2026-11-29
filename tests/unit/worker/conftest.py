"""Fixtures for worker unit tests."""

import pytest

from domain_pipeline.worker.delegation.lookup import (
    DelegationChecker,
    DelegationCheckerRequest,
)


@pytest.fixture(name="checker")
def fixture_checker() -> DelegationChecker:
    """Build a checker whose DNS calls are replaced by each focused test."""
    return DelegationChecker(DelegationCheckerRequest(delegation_retry_attempts=2))
