"""Regression tests for artifact API failures and recovery."""

from __future__ import annotations

import http.client
import time
import urllib.error
from email.message import Message
from io import BytesIO
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.request import HTTPSHandler, Request

import pytest

from workflow_pipeline.pipeline_run import artifact_correlation as correlation


def test_artifact_download_keeps_the_api_token_on_the_api_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exercise the real opener with a synthetic HTTPS redirect response."""
    api_path = "https://api.github.com/repos/oxfa/niamodretlif/actions/artifacts/456/zip"
    download_url = "https://example.invalid/signed-download"

    def api_response(_handler: HTTPSHandler, request: Request) -> http.client.HTTPResponse:
        assert request.full_url == api_path
        assert request.get_header("Authorization") == "Bearer fixture-token"
        socket = Mock()
        socket.makefile.return_value = BytesIO(
            f"HTTP/1.1 302 Found\r\nLocation: {download_url}\r\nContent-Length: 0\r\n\r\n"
            .encode("ascii")
        )
        response = http.client.HTTPResponse(socket, url=request.full_url)
        response.begin()
        return response

    def download(url: str, *, timeout: int) -> BytesIO:
        assert (url, timeout) == (download_url, 60)
        return BytesIO(b"artifact data")

    monkeypatch.setattr(HTTPSHandler, "https_open", api_response)
    monkeypatch.setattr(correlation.urllib.request, "urlopen", download)
    api = correlation.GitHubActionsAPI(
        "https://api.github.com", "oxfa/niamodretlif", "fixture-token"
    )
    assert api.artifact_zip(456) == b"artifact data"


@pytest.mark.parametrize(
    ("method", "args", "path", "redirected"),
    [
        ("step_log", (123, 19), "/jobs/123/steps/19/logs", True),
        ("metadata", (456,), "/artifacts/456", False),
        ("artifact_zip", (456,), "/artifacts/456/zip", True),
    ],
)
def test_bad_gateway_retries_same_api_get(
    monkeypatch: pytest.MonkeyPatch,
    method: str,
    args: tuple[int, ...],
    path: str,
    redirected: bool,
) -> None:
    """Bad gateway retries same api get."""
    api = correlation.GitHubActionsAPI(
        "https://api.github.com", "oxfa/niamodretlif", "fixture-token"
    )
    calls: list[tuple[str, str, str | None]] = []
    waits: list[float] = []
    location = "https://example.invalid/download"
    downloads: list[str] = []

    def open_response(request: Request, **_kwargs: object) -> BytesIO:
        calls.append(
            (request.get_method(), request.full_url, request.get_header("Authorization"))
        )
        if len(calls) == 1:
            raise urllib.error.HTTPError(
                request.full_url, 502, "Bad Gateway", Message(), None
            )
        assert waits == [1]
        if redirected:
            headers = Message()
            headers["Location"] = location
            raise urllib.error.HTTPError(request.full_url, 302, "Found", headers, None)
        return BytesIO(b'{"id":456}')

    def download(url: str, **_kwargs: object) -> BytesIO:
        downloads.append(url)
        return BytesIO(b"downloaded bytes")

    monkeypatch.setattr(api, "_opener", SimpleNamespace(open=open_response))
    monkeypatch.setattr(correlation.urllib.request, "urlopen", download)
    monkeypatch.setattr(time, "sleep", waits.append)

    expected = b"downloaded bytes" if redirected else {"id": 456}
    assert getattr(api, method)(*args) == expected
    assert calls == [("GET", api.base + path, "Bearer fixture-token")] * 2
    assert waits == [1]
    assert downloads == ([location] if redirected else [])


def test_persistent_bad_gateway_reports_the_failed_endpoint(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Persistent bad gateway reports the failed endpoint."""
    api = correlation.GitHubActionsAPI(
        "https://api.github.com", "oxfa/niamodretlif", "fixture-token"
    )
    requests: list[str] = []
    waits: list[float] = []

    def unavailable(request: Request, **_kwargs: object) -> None:
        requests.append(request.full_url)
        raise urllib.error.HTTPError(
            request.full_url, 502, "Bad Gateway", Message(), None
        )

    monkeypatch.setattr(api, "_opener", SimpleNamespace(open=unavailable))
    monkeypatch.setattr(time, "sleep", waits.append)

    with pytest.raises(
        correlation.CorrelationError, match=r"HTTP 502 for /artifacts/456/zip"
    ):
        api.artifact_zip(456)
    assert requests == [api.base + "/artifacts/456/zip"] * 2
    assert waits == [1]


class TruncatedResponse:
    """Response fixture whose body is incomplete."""

    def __enter__(self) -> TruncatedResponse:
        return self

    def __exit__(self, *_args: object) -> None:
        return None

    def read(self) -> bytes:
        """Simulate an interrupted response body."""
        # Valid JSON ensures decoding cannot mask an incorrectly returned partial body.
        raise http.client.IncompleteRead(b"{}", 5)


@pytest.mark.parametrize("redirected", [False, True], ids=["api", "download"])
def test_truncated_response_is_classified_as_incomplete(
    monkeypatch: pytest.MonkeyPatch, redirected: bool
) -> None:
    """Both API bodies and signed-download bodies must fail closed per worker."""

    def open_response(_request: object, **_kwargs: object) -> TruncatedResponse:
        """Simulate the API response or its download redirect."""
        if redirected:
            headers = Message()
            headers["Location"] = "https://example.invalid/signed-download"
            raise urllib.error.HTTPError(
                "https://api.github.com/fixture", 302, "Found", headers, None
            )
        return TruncatedResponse()

    api = correlation.GitHubActionsAPI(
        "https://api.github.com", "oxfa/niamodretlif", "fixture-token"
    )
    monkeypatch.setattr(api, "_opener", SimpleNamespace(open=open_response))
    monkeypatch.setattr(
        correlation.urllib.request, "urlopen", lambda *_a, **_k: TruncatedResponse()
    )

    expected_error = (
        "redirected download unavailable" if redirected else "GitHub API request unavailable"
    )
    with pytest.raises(correlation.CorrelationError, match=expected_error):
        if redirected:
            api.step_log(1, 5)
        else:
            api.json("/jobs/1/steps/5/logs")
