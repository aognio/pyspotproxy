from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from pyspotproxy.config import ProxyConfig, SSHConfig, TunnelConfig
from pyspotproxy.ssh.models import SSHStatus
from pyspotproxy.tunnel.diagnostics import TunnelDiagnoser
from pyspotproxy.tunnel.ssh import TunnelInfo


def configs() -> tuple[SSHConfig, TunnelConfig]:
    return (
        SSHConfig("user", Path("/tmp/key"), Path("/tmp/key.pub")),
        TunnelConfig(bind_host="127.0.0.1", bind_port=1080),
    )


def test_stopped_tunnel_is_diagnosed_without_network_probe() -> None:
    ssh_config, tunnel_config = configs()
    info = TunnelInfo(False, None, None, None, "127.0.0.1", 1080, False, None)
    with patch("pyspotproxy.tunnel.diagnostics.ManagedTunnel.status", return_value=info):
        with patch.object(TunnelDiagnoser, "_inspect_listener", return_value=None):
            diagnosis = TunnelDiagnoser(ssh_config, tunnel_config).diagnose()

    assert diagnosis.classification == "NONE"
    assert diagnosis.cause == "no persistent tunnel process"


def test_diagnoser_reports_ssh_failure_and_known_hosts() -> None:
    ssh_config, tunnel_config = configs()
    info = TunnelInfo(False, None, None, None, "127.0.0.1", 1080, False, None)
    failure = SSHStatus(False, exit_code=255, stderr="Host key verification failed.")
    with patch("pyspotproxy.tunnel.diagnostics.ManagedTunnel.status", return_value=info):
        with patch("pyspotproxy.tunnel.diagnostics.SSHProvisioner.test", return_value=failure):
            with patch(
                "pyspotproxy.tunnel.diagnostics.subprocess.run",
                return_value=SimpleNamespace(returncode=0, stdout="host key", stderr=""),
            ):
                diagnosis = TunnelDiagnoser(ssh_config, tunnel_config).diagnose("1.2.3.4")

    assert diagnosis.ssh_exit_code == 255
    assert "Host key verification failed" in diagnosis.ssh_stderr
    assert diagnosis.known_hosts == "entry present"
    assert "SSH probe failed" in diagnosis.cause


def test_diagnoser_verifies_existing_tunnel_proxy() -> None:
    ssh_config, tunnel_config = configs()
    info = TunnelInfo(
        True, 123, "1.2.3.4", "1.2.3.4", "127.0.0.1", 1080, True, "ssh -N -D 127.0.0.1:1080"
    )
    proxy = SimpleNamespace(reachable=True, observed_ip="1.2.3.4", error=None)
    with patch("pyspotproxy.tunnel.diagnostics.ManagedTunnel.status", return_value=info):
        with patch("pyspotproxy.tunnel.diagnostics.SSHProvisioner.test", return_value=SSHStatus(True, 0)):
            with patch("pyspotproxy.tunnel.diagnostics.ProxyChecker.check", return_value=proxy):
                with patch("pyspotproxy.tunnel.diagnostics.subprocess.run", return_value=SimpleNamespace(returncode=1, stdout="", stderr="")):
                    diagnosis = TunnelDiagnoser(
                        ssh_config, tunnel_config, ProxyConfig()
                    ).diagnose("1.2.3.4")

    assert diagnosis.classification == "PYSPOTPROXY_TUNNEL"
    assert diagnosis.proxy is proxy
