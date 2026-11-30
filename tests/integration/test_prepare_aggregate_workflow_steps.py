"""Exercise the Actions credential gate with offline HTTP fixtures."""

import os
from pathlib import Path
import subprocess
from typing import Any

import pytest
import yaml


@pytest.fixture
def jobs(project_root: Path) -> dict[str, Any]:
    """Load the actual reusable workflow."""
    path = project_root / ".github/workflows/_pipeline-run-batch.yml"
    return yaml.safe_load(path.read_text(encoding="utf-8"))["jobs"]


@pytest.mark.parametrize(
    ("ipinfo", "publish", "ipinfo_response", "publish_response", "exit_status"),
    [
        pytest.param("", "", "valid", "valid", 0, id="no-secrets"),
        pytest.param("ipinfo-fixture", "", "valid", "valid", 0, id="ipinfo-only"),
        pytest.param("", "publish-fixture", "valid", "valid", 0, id="publish-only"),
        pytest.param("ipinfo-fixture", "publish-fixture", "valid", "valid", 0, id="both"),
        pytest.param("ipinfo-fixture", "publish-fixture", "401", "valid", 1, id="ipinfo-rejected"),
        pytest.param("ipinfo-fixture", "publish-fixture", "valid", "401", 1, id="publish-rejected"),
        pytest.param("ipinfo-fixture", "", "malformed", "valid", 1, id="malformed-body"),
        pytest.param("", "publish-fixture", "valid", "malformed", 1, id="malformed-github-body"),
        pytest.param("ipinfo-fixture", "", "429", "valid", 1, id="rate-limited"),
        pytest.param("", "publish-fixture", "valid", "transport", 1, id="transport"),
        pytest.param(" ", "publish-fixture", "valid", "valid", 1, id="blank-present-secret"),
    ],
)
def test_actions_checks_configured_api_tokens(
    tmp_path: Path, jobs: dict[str, Any], ipinfo: str, publish: str,
    ipinfo_response: str, publish_response: str, exit_status: int,
) -> None:
    """Check every supplied secret through the real Bash step and offline HTTP fixtures."""
    steps = jobs["prepare_run"]["steps"]
    secret = "${{ secrets.IPINFO_API_TOKEN }}"
    probe = next(step for step in steps if secret in step.get("env", {}).values())
    _install_api_probe_transport(tmp_path)
    result = subprocess.run(
        ["bash", "--noprofile", "--norc", "-c", probe["run"]],
        cwd=tmp_path,
        env={
            "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}",
            "GITHUB_API_URL": "https://example.invalid",
            "IPINFO_API_TOKEN": ipinfo,
            "PIPELINE_PUBLISH_TOKEN": publish,
            "TEST_IPINFO_RESPONSE": ipinfo_response,
            "TEST_PUBLISH_RESPONSE": publish_response,
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == exit_status, result
    expected_names = []
    for name, token, url in (
        ("ipinfo", ipinfo, "https://api.ipinfo.io/lite/1.1.1.1"),
        ("publish", publish, "https://example.invalid/rate_limit"),
    ):
        if not token.strip():
            assert not (tmp_path / f"{name}-auth").exists()
            continue
        expected_names.append(name)
        assert (tmp_path / f"{name}-auth").read_text().splitlines() == [
            f"Authorization: Bearer {token.strip()}"
        ]
        arguments = (tmp_path / f"{name}-arguments").read_text().splitlines()
        assert arguments[-1] == url and "10" in arguments
        assert token.strip() not in "\n".join(arguments)
        assert token.strip() not in result.stdout + result.stderr
    requests = tmp_path / "curl-requests"
    assert (requests.read_text().splitlines() if requests.exists() else []) == expected_names


def _install_api_probe_transport(directory: Path) -> None:
    """Provide a separate fixture response and request record for each endpoint."""
    curl = directory / "curl"
    curl.write_text(
        """#!/bin/bash
case "${!#}" in
  https://api.ipinfo.io/lite/1.1.1.1)
    name=ipinfo
    response=$TEST_IPINFO_RESPONSE
    body='{"country_code":"US"}'
    ;;
  https://example.invalid/rate_limit)
    name=publish
    response=$TEST_PUBLISH_RESPONSE
    body='{"resources":{"core":{"limit":5000}}}'
    ;;
  *) exit 90 ;;
esac
printf '%s\n' "$name" >> curl-requests
cat > "$name-auth"
printf '%s\n' "$@" > "$name-arguments"
case "$response" in
  valid) printf '%s\n200' "$body" ;;
  malformed) printf '{}\n200' ;;
  transport) exit 28 ;;
  *) printf '{}\n%s' "$response" ;;
esac
""",
        encoding="utf-8",
    )
    curl.chmod(0o700)


def test_actions_credential_gate_precedes_prepare(jobs: dict[str, Any]) -> None:
    """Only the probe step receives the credential pair and gates batch preparation."""
    prepare = jobs["prepare_run"]
    steps = {step.get("name"): step for step in prepare["steps"]}
    probe = steps["Check configured API tokens"]
    assert probe["env"] == {
        "IPINFO_API_TOKEN": "${{ secrets.IPINFO_API_TOKEN }}",
        "PIPELINE_PUBLISH_TOKEN": "${{ secrets.PIPELINE_PUBLISH_TOKEN }}",
    }
    assert not (set(probe["env"]) & set(prepare["env"]))
    assert not probe.get("if") and not probe.get("continue-on-error")
    assert list(steps).index("Check configured API tokens") < list(steps).index(
        "Build committed batch state"
    )
