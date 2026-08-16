from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

import pytest

from pyspotproxy.config import SSHConfig
from pyspotproxy.ssh.hostkeys import HostKeyError, SSHHostKeyManager


def make_config(port: int = 22) -> SSHConfig:
    return SSHConfig(
        username="testuser",
        private_key=Path("/tmp/pyspotproxy-key"),
        public_key=Path("/tmp/pyspotproxy-key.pub"),
        port=port,
    )


def test_known_hosts_target_uses_standard_host_for_port_22() -> None:
    assert SSHHostKeyManager(make_config()).known_hosts_target("192.0.2.3") == "192.0.2.3"


def test_known_hosts_target_formats_nonstandard_port() -> None:
    manager = SSHHostKeyManager(make_config(2222))
    assert manager.known_hosts_target("192.0.2.3") == "[192.0.2.3]:2222"


def test_connection_command_uses_accept_new_without_null_known_hosts() -> None:
    command = SSHHostKeyManager(make_config()).connection_command("192.0.2.3")
    assert "StrictHostKeyChecking=accept-new" in command
    assert "/dev/null" not in command


def test_read_only_connection_command_does_not_accept_or_write_keys() -> None:
    command = SSHHostKeyManager(make_config()).connection_command(
        "192.0.2.3", read_only=True
    )
    assert "StrictHostKeyChecking=yes" in command
    assert "StrictHostKeyChecking=accept-new" not in command


def test_remove_stale_entry_uses_ssh_keygen() -> None:
    manager = SSHHostKeyManager(make_config(2222))
    result = CompletedProcess([], 0, stdout="updated", stderr="")
    with patch("pyspotproxy.ssh.hostkeys.subprocess.run", return_value=result) as run:
        manager.remove_stale_entry("192.0.2.3", reason="replacement")

    assert run.call_args.args[0] == ["ssh-keygen", "-R", "[192.0.2.3]:2222"]


def test_remove_stale_entry_reports_failure() -> None:
    manager = SSHHostKeyManager(make_config())
    result = CompletedProcess([], 1, stdout="", stderr="permission denied")
    with patch("pyspotproxy.ssh.hostkeys.subprocess.run", return_value=result):
        with pytest.raises(HostKeyError, match="permission denied"):
            manager.remove_stale_entry("192.0.2.3", reason="replacement")
