import json
from types import SimpleNamespace
from unittest.mock import patch

from pyspotproxy.main import parse_args
from pyspotproxy.routing.transparent import TransparentPathProbe
from pyspotproxy.runtime_options import PrivilegedRunner


def test_global_sudo_option_is_parsed(monkeypatch) -> None:
    monkeypatch.setattr("sys.argv", ["pyspotproxy", "--sudo", "route", "enable"])
    assert parse_args().sudo is True


def test_privileged_runner_uses_noninteractive_sudo_and_user() -> None:
    runner = PrivilegedRunner(allow_sudo=True)
    assert runner.command(["python", "-V"], user="gnx1") == [
        "sudo", "-n", "-u", "gnx1", "python", "-V"
    ]


def test_probe_without_sudo_is_unverified_for_another_uid() -> None:
    account = SimpleNamespace(pw_uid=1005)
    with patch("pyspotproxy.routing.transparent.pwd.getpwnam", return_value=account):
        with patch("pyspotproxy.routing.transparent.os.getuid", return_value=1000):
            result = TransparentPathProbe(allow_sudo=False).probe("gnx1", "https://example.test", "192.0.2.10")
    assert result.classification == "INSUFFICIENT_PRIVILEGE"
    assert not result.success


def test_probe_with_sudo_parses_machine_readable_helper() -> None:
    account = SimpleNamespace(pw_uid=1005)
    completed = SimpleNamespace(
        returncode=0,
        stdout=json.dumps({
            "username": "",
            "uid": 1005,
            "success": True,
            "observed_ip": "192.0.2.10",
            "expected_ip": "192.0.2.10",
            "classification": "READY",
            "error": None,
        }),
        stderr="",
    )
    with patch("pyspotproxy.routing.transparent.pwd.getpwnam", return_value=account):
        with patch("pyspotproxy.routing.transparent.os.getuid", return_value=1000):
            with patch.object(PrivilegedRunner, "run", return_value=completed) as run:
                result = TransparentPathProbe(allow_sudo=True).probe("gnx1", "https://example.test", "192.0.2.10")
    assert result.success
    assert result.classification == "READY"
    assert result.uid == 1005
    run.assert_called_once()
    assert run.call_args.kwargs["user"] == "gnx1"
