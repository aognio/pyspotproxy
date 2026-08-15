"""Tests for the SSH tunnel module."""

import socket
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch, Mock

import pytest

from pyspotproxy.config import SSHConfig, TunnelConfig
from pyspotproxy.tunnel.ssh import SSHTunnel, TunnelError


@pytest.fixture
def ssh_config() -> SSHConfig:
    """Create a sample SSH config for testing."""
    return SSHConfig(
        username="testuser",
        private_key=Path("/home/test/.ssh/id_rsa"),
        public_key=Path("/home/test/.ssh/id_rsa.pub"),
        port=22,
        ready_timeout=60,
        retry_interval=2,
    )


@pytest.fixture
def tunnel_config() -> TunnelConfig:
    """Create a sample tunnel config for testing."""
    return TunnelConfig(
        bind_host="127.0.0.1",
        bind_port=1080,
        connect_timeout=10,
        server_alive_interval=10,
        server_alive_count_max=3,
    )


class TestSSHTunnelBuildCommand:
    """Tests for SSH command construction."""

    def test_command_includes_required_flags(self, ssh_config: SSHConfig, tunnel_config: TunnelConfig) -> None:
        """SSH command should include all required flags."""
        tunnel = SSHTunnel(ssh_config, tunnel_config)
        cmd = tunnel._build_command("example.com")

        assert "-N" in cmd
        assert "-D" in cmd
        assert "-i" in cmd
        assert "-o" in cmd
        assert "BatchMode=yes" in cmd
        assert "ExitOnForwardFailure=yes" in cmd

    def test_command_includes_username_and_host(self, ssh_config: SSHConfig, tunnel_config: TunnelConfig) -> None:
        """SSH command should include username and host."""
        tunnel = SSHTunnel(ssh_config, tunnel_config)
        cmd = tunnel._build_command("example.com")

        assert "testuser@example.com" in cmd

    def test_command_includes_bind_address(self, ssh_config: SSHConfig, tunnel_config: TunnelConfig) -> None:
        """SSH command should include the correct bind address."""
        tunnel = SSHTunnel(ssh_config, tunnel_config)
        cmd = tunnel._build_command("example.com")

        assert "-D" in cmd
        d_index = cmd.index("-D")
        assert cmd[d_index + 1] == "127.0.0.1:1080"

    def test_command_includes_identity_file(self, ssh_config: SSHConfig, tunnel_config: TunnelConfig) -> None:
        """SSH command should include the identity file."""
        tunnel = SSHTunnel(ssh_config, tunnel_config)
        cmd = tunnel._build_command("example.com")

        assert "-i" in cmd
        i_index = cmd.index("-i")
        assert cmd[i_index + 1] == "/home/test/.ssh/id_rsa"

    def test_command_includes_server_alive_options(self, ssh_config: SSHConfig, tunnel_config: TunnelConfig) -> None:
        """SSH command should include server alive options."""
        tunnel = SSHTunnel(ssh_config, tunnel_config)
        cmd = tunnel._build_command("example.com")

        assert "ServerAliveInterval=10" in cmd
        assert "ServerAliveCountMax=3" in cmd
        assert "StrictHostKeyChecking=accept-new" in cmd

    def test_command_includes_connect_timeout(self, ssh_config: SSHConfig, tunnel_config: TunnelConfig) -> None:
        """SSH command should include connect timeout."""
        tunnel = SSHTunnel(ssh_config, tunnel_config)
        cmd = tunnel._build_command("example.com")

        assert "ConnectTimeout=10" in cmd


class TestSSHTunnelStart:
    """Tests for starting the SSH tunnel."""

    def test_start_creates_process(self, ssh_config: SSHConfig, tunnel_config: TunnelConfig) -> None:
        """Starting should create a subprocess."""
        tunnel = SSHTunnel(ssh_config, tunnel_config)

        with patch("subprocess.Popen") as mock_popen:
            mock_process = MagicMock()
            mock_popen.return_value = mock_process

            tunnel.start("example.com")

            assert tunnel._process is not None
            mock_popen.assert_called_once()

    def test_start_fails_if_already_running(self, ssh_config: SSHConfig, tunnel_config: TunnelConfig) -> None:
        """Starting should fail if tunnel is already running."""
        tunnel = SSHTunnel(ssh_config, tunnel_config)

        with patch("subprocess.Popen") as mock_popen:
            mock_process = MagicMock()
            mock_process.poll.return_value = None
            mock_popen.return_value = mock_process

            tunnel.start("example.com")

            with pytest.raises(TunnelError, match="already running"):
                tunnel.start("example.com")

            tunnel.stop()


class TestSSHTunnelStop:
    """Tests for stopping the SSH tunnel."""

    def test_stop_terminates_process(self, ssh_config: SSHConfig, tunnel_config: TunnelConfig) -> None:
        """Stopping should terminate the process."""
        tunnel = SSHTunnel(ssh_config, tunnel_config)

        with patch("subprocess.Popen") as mock_popen:
            mock_process = MagicMock()
            mock_process.poll.return_value = None
            mock_popen.return_value = mock_process

            tunnel.start("example.com")
            tunnel.stop()

            mock_process.terminate.assert_called_once()
            assert tunnel._process is None

    def test_stop_does_nothing_if_not_running(self, ssh_config: SSHConfig, tunnel_config: TunnelConfig) -> None:
        """Stopping should do nothing if tunnel is not running."""
        tunnel = SSHTunnel(ssh_config, tunnel_config)
        tunnel.stop()

        assert tunnel._process is None


class TestSSHTunnelWaitUntilReady:
    """Tests for wait_until_ready functionality."""

    def test_wait_returns_when_port_accepts_connection(
        self, ssh_config: SSHConfig, tunnel_config: TunnelConfig
    ) -> None:
        """Should return when port is accepting connections."""
        tunnel = SSHTunnel(ssh_config, tunnel_config)

        mock_process = MagicMock()
        mock_process.poll.return_value = None

        with patch("subprocess.Popen", return_value=mock_process):
            with patch("socket.create_connection") as mock_conn:
                mock_conn.return_value.__enter__ = MagicMock()
                mock_conn.return_value.__exit__ = MagicMock()

                tunnel.start("example.com")
                tunnel.wait_until_ready(timeout=1)

                tunnel.stop()

    def test_wait_raises_when_process_exits(
        self, ssh_config: SSHConfig, tunnel_config: TunnelConfig
    ) -> None:
        """Should raise TunnelError when process exits."""
        tunnel = SSHTunnel(ssh_config, tunnel_config)

        mock_process = MagicMock()
        mock_process.poll.return_value = 255
        mock_process.returncode = 255

        with patch("subprocess.Popen", return_value=mock_process):
            tunnel.start("example.com")

            with pytest.raises(TunnelError, match="SSH process exited"):
                tunnel.wait_until_ready(timeout=1)

    def test_wait_raises_with_exit_code(
        self, ssh_config: SSHConfig, tunnel_config: TunnelConfig
    ) -> None:
        """Error message should include exit code."""
        tunnel = SSHTunnel(ssh_config, tunnel_config)

        mock_process = MagicMock()
        mock_process.poll.return_value = 255
        mock_process.returncode = 255

        with patch("subprocess.Popen", return_value=mock_process):
            tunnel.start("example.com")

            try:
                tunnel.wait_until_ready(timeout=1)
            except TunnelError as e:
                assert "255" in str(e)
            finally:
                tunnel.stop()

    def test_wait_times_out(self, ssh_config: SSHConfig, tunnel_config: TunnelConfig) -> None:
        """Should raise TunnelError on timeout."""
        tunnel = SSHTunnel(ssh_config, tunnel_config)

        mock_process = MagicMock()
        mock_process.poll.return_value = None

        with patch("subprocess.Popen", return_value=mock_process):
            with patch("socket.create_connection", side_effect=ConnectionRefusedError()):
                tunnel.start("example.com")

                with pytest.raises(TunnelError, match="not ready after"):
                    tunnel.wait_until_ready(timeout=1)

                tunnel.stop()


class TestSSHTunnelLifecycle:
    """Tests for tunnel lifecycle management."""

    def test_context_manager_starts_and_stops(
        self, ssh_config: SSHConfig, tunnel_config: TunnelConfig
    ) -> None:
        """Context manager should start and stop the tunnel."""
        mock_process = MagicMock()
        mock_process.poll.return_value = None

        with patch("subprocess.Popen", return_value=mock_process):
            with patch("socket.create_connection") as mock_conn:
                mock_conn.return_value.__enter__ = MagicMock()
                mock_conn.return_value.__exit__ = MagicMock()

                tunnel = SSHTunnel(ssh_config, tunnel_config)

                with tunnel.connected("example.com") as t:
                    assert t.is_running()

                assert mock_process.terminate.called
                assert not tunnel.is_running()

    def test_is_running(self, ssh_config: SSHConfig, tunnel_config: TunnelConfig) -> None:
        """is_running should return correct state."""
        tunnel = SSHTunnel(ssh_config, tunnel_config)

        assert not tunnel.is_running()

        mock_process = MagicMock()
        mock_process.poll.return_value = None

        with patch("subprocess.Popen", return_value=mock_process):
            tunnel.start("example.com")
            assert tunnel.is_running()
            tunnel.stop()

        assert not tunnel.is_running()

    def test_cleanup_on_error(self, ssh_config: SSHConfig, tunnel_config: TunnelConfig) -> None:
        """Should clean up stderr file on error."""
        tunnel = SSHTunnel(ssh_config, tunnel_config)

        with patch("subprocess.Popen", side_effect=OSError("test")):
            with pytest.raises(TunnelError):
                tunnel.start("example.com")

        assert tunnel._process is None
        assert tunnel._stderr_file is None


class TestTunnelError:
    """Tests for TunnelError exception."""

    def test_error_message_format(self) -> None:
        """TunnelError should format multi-line messages correctly."""
        error = TunnelError(
            "SSH process exited before tunnel was ready\n"
            "  Exit code    255\n"
            "  Error       Permission denied"
        )
        assert "Exit code" in str(error)
        assert "Permission denied" in str(error)
