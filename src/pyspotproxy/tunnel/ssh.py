import logging
import os
import socket
import subprocess
import tempfile
import time
from pathlib import Path

from ..config import SSHConfig, TunnelConfig
from .models import TunnelStatus


_logger = logging.getLogger(__name__)


class TunnelError(Exception):
    """Raised when SSH tunnel fails."""
    pass


class SSHTunnel:
    def __init__(
        self,
        ssh_config: SSHConfig,
        tunnel_config: TunnelConfig,
    ) -> None:
        self._ssh_config = ssh_config
        self._config = tunnel_config
        self._process: subprocess.Popen | None = None
        self._stderr_file: Path | None = None

    def _get_temp_dir(self) -> Path:
        """Get the directory for temporary files."""
        xdg_runtime = os.environ.get("XDG_RUNTIME_DIR")
        if xdg_runtime:
            return Path(xdg_runtime)
        return Path(tempfile.gettempdir())

    def _build_command(self, host: str) -> list[str]:
        """Build the SSH command for dynamic forwarding."""
        bind_addr = f"{self._config.bind_host}:{self._config.bind_port}"

        return [
            "ssh",
            "-i", str(self._ssh_config.private_key),
            "-p", str(self._ssh_config.port),
            "-N",
            "-D", bind_addr,
            "-o", "BatchMode=yes",
            "-o", "ExitOnForwardFailure=yes",
            "-o", f"ConnectTimeout={self._config.connect_timeout}",
            "-o", f"ServerAliveInterval={self._config.server_alive_interval}",
            "-o", f"ServerAliveCountMax={self._config.server_alive_count_max}",
            f"{self._ssh_config.username}@{host}",
        ]

    def start(self, host: str) -> None:
        if self._process is not None:
            raise TunnelError("Tunnel is already running")

        cmd = self._build_command(host)

        _logger.debug(
            "Starting SSH dynamic tunnel: %s -i %s -N -D %s:%d %s@%s",
            cmd[0],
            cmd[2],
            self._config.bind_host,
            self._config.bind_port,
            self._ssh_config.username,
            host,
        )

        stderr_fd, self._stderr_file = tempfile.mkstemp(suffix=".stderr")
        try:
            self._process = subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=stderr_fd,
                pass_fds=(),
            )
        except Exception as e:
            self._cleanup_stderr()
            raise TunnelError(f"Failed to start SSH process: {e}") from e

    def stop(self) -> None:
        if self._process is None:
            return

        self._process.terminate()
        try:
            self._process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self._process.kill()
            self._process.wait()

        self._process = None
        self._cleanup_stderr()

    def _cleanup_stderr(self) -> None:
        """Remove the temporary stderr file if it exists."""
        if self._stderr_file:
            try:
                Path(self._stderr_file).unlink(missing_ok=True)
            except OSError:
                pass
            self._stderr_file = None

    def is_running(self) -> bool:
        if self._process is None:
            return False
        return self._process.poll() is None

    def _get_stderr_content(self) -> str:
        """Read and return the stderr content from the temp file."""
        if self._stderr_file is None:
            return ""

        try:
            content = Path(self._stderr_file).read_text()
            return content.strip()
        except OSError:
            return ""

    def _format_process_error(self) -> str:
        """Format a helpful error message from process state."""
        if self._process is None:
            return "SSH process was not started"

        exit_code = self._process.poll()
        if exit_code is None:
            return "SSH process is still running"

        stderr = self._get_stderr_content()

        lines = []
        lines.append(f"Exit code    {exit_code}")
        if stderr:
            first_line = stderr.split("\n")[0][:200]
            lines.append(f"Error       {first_line}")

        return "\n  ".join(lines)

    def wait_until_ready(self, timeout: int = 30) -> None:
        start = time.monotonic()
        poll_interval = 0.25

        while time.monotonic() - start < timeout:
            if not self.is_running():
                error_detail = self._format_process_error()
                raise TunnelError(
                    f"SSH process exited before tunnel was ready\n"
                    f"  {error_detail}"
                )

            try:
                with socket.create_connection(
                    (self._config.bind_host, self._config.bind_port),
                    timeout=1,
                ):
                    return
            except (ConnectionRefusedError, OSError):
                time.sleep(poll_interval)

        raise TunnelError(
            f"Tunnel not ready after {timeout}s on "
            f"{self._config.bind_host}:{self._config.bind_port}"
        )

    def status(self) -> TunnelStatus:
        return TunnelStatus(running=self.is_running())

    def connected(self, host: str) -> "SSHTunnelContext":
        return SSHTunnelContext(self, host)


class SSHTunnelContext:
    def __init__(self, tunnel: SSHTunnel, host: str) -> None:
        self._tunnel = tunnel
        self._host = host

    def __enter__(self) -> SSHTunnel:
        self._tunnel.start(self._host)
        self._tunnel.wait_until_ready()
        return self._tunnel

    def __exit__(self, *args: object) -> None:
        self._tunnel.stop()
