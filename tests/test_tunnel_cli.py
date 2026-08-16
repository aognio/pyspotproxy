"""Tests for tunnel CLI commands in main.py."""

from dataclasses import replace
from unittest.mock import MagicMock, patch, Mock
import pytest

from pyspotproxy.tunnel.ssh import TunnelInfo, ManagedTunnel, TunnelError


def make_info(running=False, pid=None, target_host=None, target_ip=None,
              owned_by_spotproxy=False, process_info=None):
    """Create a TunnelInfo with sensible defaults."""
    return TunnelInfo(
        running=running,
        pid=pid,
        target_host=target_host,
        target_ip=target_ip,
        bind_host="127.0.0.1",
        bind_port=1080,
        owned_by_spotproxy=owned_by_spotproxy,
        process_info=process_info,
    )


class TestManagedTunnelStatus:
    """Tests for ManagedTunnel.status()."""

    def test_status_returns_not_running_when_no_metadata(self) -> None:
        """status() should return not running when no metadata exists."""
        ssh_config = MagicMock()
        tunnel_config = MagicMock()
        tunnel_config.bind_host = "127.0.0.1"
        tunnel_config.bind_port = 1080

        with patch("pyspotproxy.tunnel.ssh.load_tunnel_metadata", return_value=None):
            managed = ManagedTunnel(ssh_config, tunnel_config)
            info = managed.status()

            assert not info.running
            assert info.pid is None
            assert info.owned_by_spotproxy is False

    def test_status_returns_running_when_port_listening(self) -> None:
        """status() should return running when port is listening."""
        ssh_config = MagicMock()
        tunnel_config = MagicMock()
        tunnel_config.bind_host = "127.0.0.1"
        tunnel_config.bind_port = 1080

        metadata = MagicMock()
        metadata.pid = 12345
        metadata.target_host = "vm.example.com"
        metadata.target_ip = "1.2.3.4"
        metadata.bind_host = "127.0.0.1"
        metadata.bind_port = 1080

        with patch("pyspotproxy.tunnel.ssh.load_tunnel_metadata", return_value=metadata):
            with patch.object(ManagedTunnel, "_is_port_listening", return_value=True):
                with patch.object(ManagedTunnel, "_get_listener_pid", return_value=12345):
                    with patch.object(ManagedTunnel, "_get_process_info", return_value="/usr/bin/ssh -N -D 127.0.0.1:1080 testuser@vm.example.com"):
                        managed = ManagedTunnel(ssh_config, tunnel_config)
                        info = managed.status()

                    assert info.running
                    assert info.pid == 12345
                    assert info.target_host == "vm.example.com"
                    assert info.target_ip == "1.2.3.4"

    def test_status_clears_stale_metadata(self) -> None:
        """status() should clear stale metadata when port is not listening."""
        ssh_config = MagicMock()
        tunnel_config = MagicMock()
        tunnel_config.bind_host = "127.0.0.1"
        tunnel_config.bind_port = 1080

        metadata = MagicMock()
        metadata.pid = 99999

        with patch("pyspotproxy.tunnel.ssh.load_tunnel_metadata", return_value=metadata):
            with patch.object(ManagedTunnel, "_is_port_listening", return_value=False):
                with patch("pyspotproxy.tunnel.ssh.clear_tunnel_metadata") as mock_clear:
                    managed = ManagedTunnel(ssh_config, tunnel_config)
                    info = managed.status()

                    assert not info.running
                    mock_clear.assert_called_once()

    def test_status_adopts_matching_persistent_tunnel(self) -> None:
        ssh_config = MagicMock()
        ssh_config.username = "testuser"
        ssh_config.port = 22
        tunnel_config = MagicMock(bind_host="127.0.0.1", bind_port=1080)
        metadata = MagicMock(
            pid=12345,
            target_host="vm.example.com",
            target_ip="1.2.3.4",
            bind_host="127.0.0.1",
            bind_port=1080,
            ssh_user="testuser",
            ssh_port=22,
        )
        command = "/usr/bin/ssh -p 22 -N -D 127.0.0.1:1080 testuser@vm.example.com"
        with patch("pyspotproxy.tunnel.ssh.load_tunnel_metadata", return_value=metadata):
            with patch.object(ManagedTunnel, "_is_port_listening", return_value=True):
                with patch.object(ManagedTunnel, "_get_listener_pid", return_value=12345):
                    with patch.object(ManagedTunnel, "_process_uid", return_value=0):
                        with patch.object(ManagedTunnel, "_get_process_info", return_value=command):
                            with patch("os.getuid", return_value=0):
                                info = ManagedTunnel(ssh_config, tunnel_config).status()

        assert info.owned_by_spotproxy

    def test_status_rejects_matching_metadata_when_listener_pid_differs(self) -> None:
        ssh_config = MagicMock(username="testuser", port=22)
        tunnel_config = MagicMock(bind_host="127.0.0.1", bind_port=1080)
        metadata = MagicMock(
            pid=12345, target_host="vm.example.com", target_ip="1.2.3.4",
            bind_host="127.0.0.1", bind_port=1080, ssh_user="testuser", ssh_port=22,
        )
        command = "/usr/bin/ssh -p 22 -N -D 127.0.0.1:1080 testuser@vm.example.com"
        with patch("pyspotproxy.tunnel.ssh.load_tunnel_metadata", return_value=metadata):
            with patch.object(ManagedTunnel, "_is_port_listening", return_value=True):
                with patch.object(ManagedTunnel, "_get_listener_pid", return_value=54321):
                    with patch.object(ManagedTunnel, "_process_uid", return_value=0):
                        with patch.object(ManagedTunnel, "_get_process_info", return_value=command):
                            with patch("os.getuid", return_value=0):
                                info = ManagedTunnel(ssh_config, tunnel_config).status()

        assert not info.owned_by_spotproxy


class TestManagedTunnelCheck:
    """Tests for ManagedTunnel.check()."""

    def test_check_returns_false_when_not_running(self) -> None:
        """check() should return False when tunnel is not running."""
        ssh_config = MagicMock()
        tunnel_config = MagicMock()
        tunnel_config.bind_host = "127.0.0.1"
        tunnel_config.bind_port = 1080

        with patch.object(ManagedTunnel, "_get_tunnel_info", return_value=make_info()):
            managed = ManagedTunnel(ssh_config, tunnel_config)
            healthy, ip = managed.check()
            assert healthy is False
            assert ip is None

    def test_check_returns_true_when_running(self) -> None:
        """check() should return True when tunnel is running."""
        ssh_config = MagicMock()
        tunnel_config = MagicMock()
        tunnel_config.bind_host = "127.0.0.1"
        tunnel_config.bind_port = 1080

        with patch.object(ManagedTunnel, "_get_tunnel_info", return_value=make_info(
            running=True, pid=1234, target_host="vm.example.com", target_ip="1.2.3.4",
            owned_by_spotproxy=True, process_info="ssh"
        )):
            managed = ManagedTunnel(ssh_config, tunnel_config)
            healthy, ip = managed.check()
            assert healthy is True
            assert ip == "1.2.3.4"

    def test_check_returns_false_on_ip_mismatch(self) -> None:
        """check() should return False when expected_ip doesn't match."""
        ssh_config = MagicMock()
        tunnel_config = MagicMock()
        tunnel_config.bind_host = "127.0.0.1"
        tunnel_config.bind_port = 1080

        with patch.object(ManagedTunnel, "_get_tunnel_info", return_value=make_info(
            running=True, pid=1234, target_host="vm.example.com", target_ip="5.6.7.8",
            owned_by_spotproxy=True, process_info="ssh"
        )):
            managed = ManagedTunnel(ssh_config, tunnel_config)
            healthy, ip = managed.check(expected_ip="1.2.3.4")
            assert healthy is False
            assert ip == "5.6.7.8"


class TestManagedTunnelStart:
    """Tests for ManagedTunnel.start()."""

    def test_start_fails_when_port_occupied(self) -> None:
        """start() should fail if port is occupied by another process."""
        ssh_config = MagicMock()
        tunnel_config = MagicMock()
        tunnel_config.bind_host = "127.0.0.1"
        tunnel_config.bind_port = 1080

        with patch.object(ManagedTunnel, "_get_tunnel_info", return_value=make_info()):
            with patch.object(ManagedTunnel, "_is_port_listening", return_value=True):
                managed = ManagedTunnel(ssh_config, tunnel_config)
                with pytest.raises(TunnelError, match="occupied"):
                    managed.start("1.2.3.4", "1.2.3.4")

    def test_start_saves_metadata_on_success(self) -> None:
        """start() should save tunnel metadata on success."""
        ssh_config = MagicMock()
        tunnel_config = MagicMock()
        tunnel_config.bind_host = "127.0.0.1"
        tunnel_config.bind_port = 1080

        mock_proc = MagicMock()
        mock_proc.pid = 99999
        mock_proc.poll.return_value = None

        def is_port_listening_side_effect() -> bool:
            is_port_listening_side_effect.call_count += 1
            return is_port_listening_side_effect.call_count > 1

        is_port_listening_side_effect.call_count = 0

        with patch.object(ManagedTunnel, "_get_tunnel_info", return_value=make_info()):
            with patch.object(ManagedTunnel, "_is_port_listening", side_effect=is_port_listening_side_effect):
                with patch("subprocess.Popen", return_value=mock_proc):
                    with patch("pyspotproxy.tunnel.ssh.save_tunnel_metadata") as mock_save:
                        managed = ManagedTunnel(ssh_config, tunnel_config)
                        managed.start("1.2.3.4", "1.2.3.4")
                        mock_save.assert_called_once()

    def test_start_preserves_ssh_failure_before_terminating(self) -> None:
        ssh_config = MagicMock()
        ssh_config.port = 22
        tunnel_config = MagicMock()
        tunnel_config.bind_host = "127.0.0.1"
        tunnel_config.bind_port = 1080
        tunnel_config.connect_timeout = 10

        mock_proc = MagicMock()
        mock_proc.pid = 123
        mock_proc.poll.return_value = 255
        mock_proc.returncode = 255

        with patch.object(ManagedTunnel, "_get_tunnel_info", return_value=make_info()):
            with patch.object(ManagedTunnel, "_is_port_listening", return_value=False):
                with patch("subprocess.Popen", return_value=mock_proc):
                    managed = ManagedTunnel(ssh_config, tunnel_config)
                    with patch.object(
                        managed, "_read_stderr", return_value="Host key verification failed."
                    ):
                        with pytest.raises(TunnelError, match="Exit code: 255") as error:
                            managed.start("1.2.3.4", "1.2.3.4")

        assert "Host key verification failed" in str(error.value)
        mock_proc.terminate.assert_not_called()


class TestManagedTunnelStop:
    """Tests for ManagedTunnel.stop()."""

    def test_stop_does_nothing_when_not_running(self) -> None:
        """stop() should be idempotent when not running."""
        ssh_config = MagicMock()
        tunnel_config = MagicMock()
        tunnel_config.bind_host = "127.0.0.1"
        tunnel_config.bind_port = 1080

        with patch.object(ManagedTunnel, "_get_tunnel_info", return_value=make_info()):
            with patch("pyspotproxy.tunnel.ssh.clear_tunnel_metadata") as mock_clear:
                managed = ManagedTunnel(ssh_config, tunnel_config)
                managed.stop()
                mock_clear.assert_called_once()

    def test_stop_refuses_foreign_tunnel(self) -> None:
        """stop() should refuse to stop tunnels not owned by spotproxy."""
        ssh_config = MagicMock()
        tunnel_config = MagicMock()
        tunnel_config.bind_host = "127.0.0.1"
        tunnel_config.bind_port = 1080

        with patch.object(ManagedTunnel, "_get_tunnel_info", return_value=make_info(
            running=True, pid=55555, target_host="other", target_ip="5.5.5.5",
            owned_by_spotproxy=False, process_info="ssh -D 1080"
        )):
            managed = ManagedTunnel(ssh_config, tunnel_config)
            with pytest.raises(TunnelError, match="not owned by spotproxy"):
                managed.stop()
