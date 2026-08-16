from pathlib import Path
from unittest.mock import patch

from pyspotproxy.doctor import CheckContext, DoctorCheckStatus
from pyspotproxy.doctor.checks import ManagedTunnelHealthCheck
from pyspotproxy.ssh.models import SSHProbeClassification
from pyspotproxy.tunnel.diagnostics import TunnelDiagnosis
from pyspotproxy.tunnel.ssh import TunnelInfo


def context(identity_status: str) -> CheckContext:
    return CheckContext(
        ssh_private_key=Path("/tmp/key"),
        ssh_public_key=Path("/tmp/key.pub"),
        tunnel_bind_host="127.0.0.1",
        tunnel_bind_port=1080,
        redsocks_bind_host="127.0.0.1",
        redsocks_bind_port=12345,
        routing_users=(),
        routing_ports=(80, 443),
        vm_public_ip="192.0.2.2",
        vm_name="configured-vm",
        vm_instance_id="instance-222",
        vm_identity_status=identity_status,
    )


def diagnosis(classification: SSHProbeClassification, identity_status: str) -> TunnelDiagnosis:
    return TunnelDiagnosis(
        classification="NONE",
        info=TunnelInfo(False, None, None, None, "127.0.0.1", 1080, False, None),
        ssh_reachable=classification == SSHProbeClassification.READY,
        ssh_classification=classification.value,
        vm_instance_id="instance-222",
        vm_identity_status=identity_status,
        ssh_stderr="Host key verification failed" if classification == SSHProbeClassification.HOST_KEY_CHANGED else "",
        cause=f"SSH probe failed ({classification.value.lower()})",
    )


def test_missing_tunnel_reports_stale_host_key_as_root_cause() -> None:
    result = diagnosis(SSHProbeClassification.HOST_KEY_CHANGED, "NEW")
    with patch("pyspotproxy.tunnel.diagnostics.TunnelDiagnoser.diagnose", return_value=result) as diagnose:
        check = ManagedTunnelHealthCheck().run(context("NEW"))

    diagnose.assert_called_once()
    assert check.status == DoctorCheckStatus.ERROR
    assert check.fixable is True
    assert any("HOST_KEY_CHANGED" in detail for detail in check.details)
    assert any("safe to refresh" in detail for detail in check.details)


def test_same_identity_host_key_change_refuses_repair() -> None:
    result = diagnosis(SSHProbeClassification.HOST_KEY_CHANGED, "UNCHANGED")
    with patch("pyspotproxy.tunnel.diagnostics.TunnelDiagnoser.diagnose", return_value=result):
        check = ManagedTunnelHealthCheck().run(context("UNCHANGED"))

    assert check.status == DoctorCheckStatus.ERROR
    assert check.fixable is False
    assert any("automatic replacement refused" in detail for detail in check.details)


def test_missing_tunnel_with_ready_ssh_identifies_tunnel_as_remaining_cause() -> None:
    result = diagnosis(SSHProbeClassification.READY, "UNCHANGED")
    result = TunnelDiagnosis(
        **{**result.__dict__, "cause": "no persistent tunnel process"}
    )
    with patch("pyspotproxy.tunnel.diagnostics.TunnelDiagnoser.diagnose", return_value=result):
        check = ManagedTunnelHealthCheck().run(context("UNCHANGED"))

    assert check.status == DoctorCheckStatus.INFO
    assert "no persistent tunnel process" in check.message
