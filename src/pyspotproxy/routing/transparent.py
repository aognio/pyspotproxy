"""Read-only end-to-end checks for the UID-specific transparent path."""

import json
import logging
import os
import pwd
import sys
from dataclasses import dataclass

import requests

from ..proxy.checker import _is_valid_ipv4
from ..runtime_options import PrivilegeUnavailable, PrivilegedRunner

_logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class TransparentProbeResult:
    username: str
    uid: int | None
    success: bool
    observed_ip: str | None
    expected_ip: str | None
    classification: str
    error: str | None = None


class TransparentPathProbe:
    """Probe HTTP as the configured user, allowing nftables to redirect it."""

    def __init__(self, allow_sudo: bool = False) -> None:
        self._privileged = PrivilegedRunner(allow_sudo=allow_sudo)

    def probe(self, username: str, url: str, expected_ip: str | None, timeout: int = 10) -> TransparentProbeResult:
        try:
            account = pwd.getpwnam(username)
        except KeyError:
            return TransparentProbeResult(username, None, False, None, expected_ip, "USER_NOT_FOUND", "local user does not exist")
        target_uid = account.pw_uid
        if target_uid == os.getuid():
            return self._request(username, target_uid, url, expected_ip, timeout)
        try:
            result = self._privileged.run(
                [sys.executable, "-m", "pyspotproxy.routing.transparent_probe",
                 "--url", url, "--uid", str(target_uid),
                 *(["--expected-ip", expected_ip] if expected_ip else [])],
                user=username, capture_output=True, text=True, timeout=timeout + 2,
            )
        except PrivilegeUnavailable as exc:
            return TransparentProbeResult(username, target_uid, False, None, expected_ip, "INSUFFICIENT_PRIVILEGE", str(exc))
        except OSError as exc:
            return TransparentProbeResult(username, target_uid, False, None, expected_ip, "PROBE_ERROR", str(exc))
        if result.returncode != 0 and not result.stdout.strip():
            return TransparentProbeResult(username, target_uid, False, None, expected_ip, "TRANSPARENT_PATH_FAILED", result.stderr.strip())
        try:
            payload = json.loads(result.stdout)
            probe = TransparentProbeResult(**payload)
            if probe.username != username:
                probe = TransparentProbeResult(username, probe.uid, probe.success, probe.observed_ip, probe.expected_ip, probe.classification, probe.error)
            return probe
        except (TypeError, ValueError, json.JSONDecodeError) as exc:
            return TransparentProbeResult(username, target_uid, False, None, expected_ip, "PROBE_ERROR", str(exc))

    def _request(self, username: str, uid: int, url: str, expected_ip: str | None, timeout: int) -> TransparentProbeResult:
        try:
            session = requests.Session()
            session.trust_env = False
            response = session.get(url, timeout=timeout)
            response.raise_for_status()
            observed = response.text.strip()
            if not _is_valid_ipv4(observed):
                return TransparentProbeResult(username, uid, False, observed, expected_ip, "INVALID_EXIT_IP", "health endpoint did not return an IPv4 address")
            if expected_ip and observed != expected_ip:
                return TransparentProbeResult(username, uid, False, observed, expected_ip, "LEAK_DETECTED", "transparent path exit IP differs from the Spot VM")
            return TransparentProbeResult(username, uid, True, observed, expected_ip, "READY")
        except requests.RequestException as exc:
            _logger.debug("Transparent probe failed user=%s error=%s", username, exc)
            return TransparentProbeResult(username, uid, False, None, expected_ip, "TRANSPARENT_PATH_FAILED", str(exc))
