"""Verify Worker treats authentication failures during actual lookups as fatal."""

from unittest.mock import Mock

import pytest
import requests

from workflow_pipeline.worker.ip_location.providers import (
    FatalIPLocationCredentialError,
    IPInfoLiteProvider,
)


@pytest.mark.parametrize("status", [401, 403])
@pytest.mark.parametrize("ips", [["192.0.2.1"], ["192.0.2.1", "192.0.2.2"]])
def test_ipinfo_worker_lookup_rejects_invalid_credentials(
    status: int, ips: list[str]
) -> None:
    """Authentication failures are fatal for single and bulk requests."""
    response = requests.Response()
    response.status_code = status
    session = Mock()
    session.get.return_value = response
    session.post.return_value = response
    provider = IPInfoLiteProvider(session=session, token="fixture-token")

    with pytest.raises(FatalIPLocationCredentialError, match=f"HTTP {status}"):
        provider.lookup_ips(ips)
    assert len(session.mock_calls) == 1
    assert "?token=fixture-token" in session.mock_calls[0].args[0]
