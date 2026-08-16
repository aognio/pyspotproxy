from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

import pytest

from pyspotproxy.config import SSHConfig
from pyspotproxy.ssh.models import SSHProbeClassification, SSHStatus
from pyspotproxy.ssh.provisioner import (
    SSHProvisioner,
    SSHReadinessError,
    classify_ssh_failure,
)


TEST_PUBLIC_IP = "192.0.2.2"


def ssh_config() -> SSHConfig:
    return SSHConfig(
        username="proxy",
        private_key=Path("/tmp/proxy-key"),
        public_key=Path("/tmp/proxy-key.pub"),
        ready_timeout=150,
        retry_interval=2,
        probe_timeout=3,
    )


def test_probe_requires_expected_readiness_marker() -> None:
    result = CompletedProcess([], 0, stdout="other\n", stderr="")
    with patch("pyspotproxy.ssh.provisioner.subprocess.run", return_value=result):
        status = SSHProvisioner(ssh_config()).test(TEST_PUBLIC_IP)

    assert status.ready is False
    assert status.classification == SSHProbeClassification.SSH_ERROR
    assert status.stdout == "other"


def test_new_vm_reconciles_recycled_ip_before_first_probe() -> None:
    provisioner = SSHProvisioner(ssh_config())
    with patch.object(provisioner.host_keys, "remove_stale_entry") as remove:
        provisioner.prepare_for_vm(
            TEST_PUBLIC_IP,
            replacement=True,
            previous_identity=None,
            current_identity="222",
        )

    remove.assert_called_once()
    assert remove.call_args.args[0] == TEST_PUBLIC_IP


def test_unchanged_identity_preserves_known_hosts() -> None:
    provisioner = SSHProvisioner(ssh_config())
    with patch.object(provisioner.host_keys, "remove_stale_entry") as remove:
        provisioner.prepare_for_vm(
            TEST_PUBLIC_IP,
            replacement=False,
            previous_identity="222",
            current_identity="222",
        )
    remove.assert_not_called()


def test_readiness_retries_transient_failures_then_succeeds() -> None:
    provisioner = SSHProvisioner(ssh_config())
    statuses = [
        SSHStatus(False, 255, stderr="Connection refused", classification=SSHProbeClassification.CONNECTION_REFUSED),
        SSHStatus(False, 255, stderr="Connection timed out", classification=SSHProbeClassification.CONNECTION_TIMEOUT),
        SSHStatus(True, 0, stdout="pyspotproxy-ready", classification=SSHProbeClassification.READY),
    ]
    with patch.object(provisioner, "test", side_effect=statuses), patch(
        "pyspotproxy.ssh.provisioner.time.sleep"
    ) as sleep:
        status = provisioner.wait_until_ready(TEST_PUBLIC_IP)

    assert status.classification == SSHProbeClassification.READY
    assert status.attempt == 3
    assert sleep.call_count == 2


def test_authentication_failure_is_not_retried() -> None:
    provisioner = SSHProvisioner(ssh_config())
    failure = SSHStatus(
        False,
        255,
        stderr="Permission denied (publickey).",
        classification=SSHProbeClassification.AUTHENTICATION_FAILED,
    )
    with patch.object(provisioner, "test", return_value=failure) as test, patch(
        "pyspotproxy.ssh.provisioner.time.sleep"
    ) as sleep:
        with pytest.raises(SSHReadinessError, match="authentication failed"):
            provisioner.wait_until_ready(TEST_PUBLIC_IP)

    test.assert_called_once()
    sleep.assert_not_called()


def test_same_identity_host_key_change_is_security_failure() -> None:
    provisioner = SSHProvisioner(ssh_config())
    failure = SSHStatus(
        False,
        255,
        stderr="REMOTE HOST IDENTIFICATION HAS CHANGED",
        classification=SSHProbeClassification.HOST_KEY_CHANGED,
    )
    with patch.object(provisioner, "test", return_value=failure):
        with pytest.raises(SSHReadinessError, match="unexpectedly changed"):
            provisioner.wait_until_ready(TEST_PUBLIC_IP)


def test_classification_preserves_unknown_ssh_failure() -> None:
    assert classify_ssh_failure("ssh: fatal: unexpected provider error") == SSHProbeClassification.SSH_ERROR
