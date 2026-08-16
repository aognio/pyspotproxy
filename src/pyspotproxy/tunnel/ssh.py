"""Persistent SSH tunnel manager for SpotProxy.

This module provides a managed persistent SSH SOCKS tunnel that survives
the command that created it.
"""

import logging
import os
import signal
import socket
import subprocess
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from ..config import SSHConfig, TunnelConfig
from ..diagnostics import format_command, truncate_output
from ..ssh.hostkeys import SSHHostKeyManager
from ..runtime import (
    TunnelMetadata,
    get_runtime_paths,
    save_tunnel_metadata,
    load_tunnel_metadata,
    clear_tunnel_metadata,
)
from .models import TunnelStatus


_logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class TunnelInfo:
    """Information about a managed tunnel."""
    running: bool
    pid: int | None
    target_host: str | None
    target_ip: str | None
    bind_host: str
    bind_port: int
    owned_by_spotproxy: bool
    process_info: str | None


class TunnelError(Exception):
    """Raised when tunnel operation fails."""
    pass


class SSHTunnel:
    """Manages SSH SOCKS tunnels for SpotProxy.

    Supports both temporary (context manager) and persistent (managed) modes.
    """

    def __init__(
        self,
        ssh_config: SSHConfig,
        tunnel_config: TunnelConfig,
    ) -> None:
        self._ssh_config = ssh_config
        self._config = tunnel_config
        self._process: subprocess.Popen | None = None
        self._stderr_file: Path | None = None
        self._host_keys = SSHHostKeyManager(ssh_config)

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
            *self._host_keys.host_key_options(),
            f"{self._ssh_config.username}@{host}",
        ]

    def start(self, host: str) -> None:
        if self._process is not None:
            raise TunnelError("Tunnel is already running")

        cmd = self._build_command(host)

        _logger.debug(
            "Starting temporary SSH SOCKS tunnel bind=%s:%s target=%s@%s key=%s",
            self._config.bind_host,
            self._config.bind_port,
            self._ssh_config.username,
            host,
            self._ssh_config.private_key,
        )
        _logger.debug("Executing: %s", format_command(cmd))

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
            first_line = truncate_output(stderr.split("\n")[0])[:200]
            lines.append(f"Error       {first_line}")

        return "\n  ".join(lines)

    def wait_until_ready(self, timeout: int = 30) -> None:
        start = time.monotonic()
        poll_interval = 0.25

        while time.monotonic() - start < timeout:
            if not self.is_running():
                error_detail = self._format_process_error()
                _logger.debug("SSH tunnel process exited: %s", error_detail)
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
    """Context manager for temporary tunnels."""

    def __init__(self, tunnel: SSHTunnel, host: str) -> None:
        self._tunnel = tunnel
        self._host = host

    def __enter__(self) -> SSHTunnel:
        self._tunnel.start(self._host)
        self._tunnel.wait_until_ready()
        return self._tunnel

    def __exit__(self, *args: object) -> None:
        self._tunnel.stop()


class ManagedTunnel:
    """Manages persistent SSH tunnels that survive command completion.

    Uses runtime directory to persist tunnel metadata across invocations.
    """

    def __init__(
        self,
        ssh_config: SSHConfig,
        tunnel_config: TunnelConfig,
    ) -> None:
        self._ssh_config = ssh_config
        self._config = tunnel_config
        self._stderr_file: Path | None = None
        self._host_keys = SSHHostKeyManager(ssh_config)

    def _read_stderr(self) -> str:
        if self._stderr_file is None:
            return ""
        try:
            return truncate_output(self._stderr_file.read_text())
        except OSError:
            return ""

    def _clear_stderr(self) -> None:
        if self._stderr_file is not None:
            try:
                self._stderr_file.unlink(missing_ok=True)
            except OSError:
                pass
            self._stderr_file = None

    def _is_port_listening(self) -> bool:
        """Check if the SOCKS port is listening."""
        try:
            with socket.create_connection(
                (self._config.bind_host, self._config.bind_port),
                timeout=1,
            ):
                return True
        except (ConnectionRefusedError, OSError):
            return False

    def _get_process_info(self, pid: int) -> str | None:
        """Get process command line info."""
        try:
            result = subprocess.run(
                ["ps", "-p", str(pid), "-o", "cmd="],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if result.returncode == 0:
                return result.stdout.strip()
        except (subprocess.TimeoutExpired, FileNotFoundError):
            pass
        return None

    def _get_listener_pid(self) -> int | None:
        """Return the PID that owns the configured listening socket."""
        try:
            result = subprocess.run(
                ["ss", "-ltnp", f"sport = :{self._config.bind_port}"],
                capture_output=True,
                text=True,
                check=False,
                timeout=5,
            )
            import re
            match = re.search(r"pid=(\d+)", result.stdout)
            return int(match.group(1)) if match else None
        except (OSError, ValueError, subprocess.TimeoutExpired):
            return None

    @staticmethod
    def _process_uid(pid: int) -> int | None:
        try:
            return os.stat(f"/proc/{pid}").st_uid
        except OSError:
            return None

    def _get_tunnel_info(self) -> TunnelInfo:
        """Get information about the current tunnel state."""
        metadata = load_tunnel_metadata()

        if metadata is None:
            return TunnelInfo(
                running=False,
                pid=None,
                target_host=None,
                target_ip=None,
                bind_host=self._config.bind_host,
                bind_port=self._config.bind_port,
                owned_by_spotproxy=False,
                process_info=None,
            )

        pid = metadata.pid

        if self._is_port_listening():
            listener_pid = self._get_listener_pid()
            if listener_pid is not None:
                pid = listener_pid
            process_info = self._get_process_info(pid)
            process_uid = self._process_uid(pid)
            owned = self._is_owned_process(process_info, metadata)
            if listener_pid is not None and listener_pid != metadata.pid:
                owned = False
            if process_uid is not None and process_uid != os.getuid():
                owned = False
            _logger.debug(
                "Tunnel listener pid=%s uid=%s metadata_pid=%s process=%s owned=%s",
                listener_pid or "<unavailable>", process_uid or "<unknown>",
                metadata.pid, process_info or "<unknown>", owned,
            )
            if owned:
                _logger.debug(
                    "Existing managed tunnel found pid=%s target=%s classification=MANAGED_HEALTHY",
                    pid, metadata.target_ip,
                )
            else:
                _logger.debug(
                    "Tunnel classification=FOREIGN; refusing to terminate pid=%s",
                    pid,
                )
            return TunnelInfo(
                running=True,
                pid=pid,
                target_host=metadata.target_host,
                target_ip=metadata.target_ip,
                bind_host=self._config.bind_host,
                bind_port=self._config.bind_port,
                owned_by_spotproxy=owned,
                process_info=process_info,
            )

        clear_tunnel_metadata()
        return TunnelInfo(
            running=False,
            pid=None,
            target_host=None,
            target_ip=None,
            bind_host=self._config.bind_host,
            bind_port=self._config.bind_port,
            owned_by_spotproxy=False,
            process_info=None,
        )

    def _is_owned_process(
        self,
        process_info: str | None,
        metadata: TunnelMetadata,
    ) -> bool:
        if not process_info:
            return False
        command = process_info.split()
        if not command or Path(command[0]).name != "ssh":
            return False
        bind = f"{metadata.bind_host}:{metadata.bind_port}"
        expected_target = f"{metadata.ssh_user}@{metadata.target_host}" if metadata.ssh_user else metadata.target_host
        if "-N" not in command or "-D" not in command or bind not in command:
            return False
        if expected_target not in command:
            return False
        if metadata.ssh_port and "-p" in command:
            port_index = command.index("-p")
            if port_index + 1 >= len(command) or command[port_index + 1] != str(metadata.ssh_port):
                return False
        return True

    def status(self) -> TunnelInfo:
        """Get current tunnel status without modifying anything."""
        return self._get_tunnel_info()

    def check(self, expected_ip: str | None = None) -> tuple[bool, str | None]:
        """Check if tunnel is healthy and optionally verify exit IP.

        Returns (healthy, observed_ip or None).
        """
        info = self._get_tunnel_info()

        if not info.running:
            return False, None

        if expected_ip and info.target_ip != expected_ip:
            return False, info.target_ip

        return True, info.target_ip

    def start(self, host: str, public_ip: str) -> None:
        """Start a persistent tunnel to the specified host."""
        info = self._get_tunnel_info()

        if info.running and info.owned_by_spotproxy:
            if info.target_ip == public_ip:
                _logger.debug(
                    "Tunnel healthy; no restart required pid=%s target_ip=%s",
                    info.pid,
                    public_ip,
                )
                _logger.debug("Tunnel decision=reuse pid=%s", info.pid)
                return
            else:
                self.stop()
                time.sleep(1)

        if self._is_port_listening():
            raise TunnelError(
                f"Port {self._config.bind_port} is occupied by another process"
            )

        cmd = [
            "ssh",
            "-i", str(self._ssh_config.private_key),
            "-p", str(self._ssh_config.port),
            "-N",
            "-D", f"{self._config.bind_host}:{self._config.bind_port}",
            "-o", "BatchMode=yes",
            "-o", "ExitOnForwardFailure=yes",
            "-o", f"ConnectTimeout={self._config.connect_timeout}",
            "-o", f"ServerAliveInterval={self._config.server_alive_interval}",
            "-o", f"ServerAliveCountMax={self._config.server_alive_count_max}",
            *self._host_keys.host_key_options(),
            f"{self._ssh_config.username}@{host}",
        ]

        _logger.info("Starting persistent tunnel to %s (%s)", host, public_ip)
        _logger.debug(
            "Persistent tunnel bind=%s:%s target=%s@%s key=%s",
            self._config.bind_host,
            self._config.bind_port,
            self._ssh_config.username,
            host,
            self._ssh_config.private_key,
        )
        _logger.debug("Executing: %s", format_command(cmd))

        stderr_fd, stderr_path = tempfile.mkstemp(suffix=".persistent-tunnel.stderr")
        self._stderr_file = Path(stderr_path)
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=stderr_fd,
            )
            os.close(stderr_fd)
        except Exception as e:
            try:
                os.close(stderr_fd)
            except OSError:
                pass
            self._clear_stderr()
            raise TunnelError(f"Failed to start tunnel: {e}") from e

        started = time.monotonic()
        timeout = self._config.connect_timeout
        if not isinstance(timeout, (int, float)):
            timeout = 10
        deadline = started + timeout
        poll_interval = 0.1
        attempt = 0
        while time.monotonic() < deadline:
            attempt += 1
            exit_code = proc.poll()
            if exit_code is not None:
                stderr = self._read_stderr()
                elapsed = time.monotonic() - started
                _logger.debug(
                    "SSH exited before SOCKS listener became ready pid=%s "
                    "exit_code=%s elapsed=%.2fs stderr=%s",
                    proc.pid, exit_code, elapsed, stderr or "<empty>",
                )
                self._clear_stderr()
                raise TunnelError(
                    "SSH exited before SOCKS listener became ready\n"
                    f"  Exit code: {exit_code}\n"
                    f"  Elapsed: {elapsed:.2f}s\n"
                    f"  stderr: {stderr or '<empty>'}"
                )
            listener = self._is_port_listening()
            listener_pid = self._get_listener_pid() if listener else None
            _logger.debug(
                "TUNNEL readiness attempt=%s process_alive=%s listener=%s listener_pid=%s",
                attempt, exit_code is None, listener, listener_pid or "<none>",
            )
            if listener:
                break
            time.sleep(poll_interval)
        else:
            elapsed = time.monotonic() - started
            _logger.debug(
                "SOCKS readiness timeout after %.2fs pid=%s; SSH process still alive",
                elapsed, proc.pid,
            )
            _logger.debug("Terminating SSH process with SIGTERM pid=%s", proc.pid)
            proc.terminate()
            proc.wait(timeout=2)
            stderr = self._read_stderr()
            _logger.debug(
                "SSH terminated by PySpotProxy signal=SIGTERM(15) pid=%s "
                "exit_code=%s stderr=%s",
                proc.pid, proc.returncode, stderr or "<empty>",
            )
            self._clear_stderr()
            raise TunnelError(
                "SOCKS listener readiness timed out; PySpotProxy terminated SSH "
                f"with SIGTERM after {elapsed:.2f}s "
                f"(exit code {proc.returncode}; stderr: {stderr or '<empty>'})"
            )

        _logger.debug("Persistent SSH tunnel ready pid=%s", proc.pid)

        metadata = TunnelMetadata(
            pid=proc.pid,
            target_host=host,
            target_ip=public_ip,
            bind_host=self._config.bind_host,
            bind_port=self._config.bind_port,
            created_at=datetime.now().isoformat(),
            ssh_user=self._ssh_config.username,
            ssh_port=self._ssh_config.port,
        )
        save_tunnel_metadata(metadata)

    def stop(self) -> None:
        """Stop the pyspotproxy-owned tunnel."""
        info = self._get_tunnel_info()

        if not info.running:
            clear_tunnel_metadata()
            self._clear_stderr()
            return

        if not info.owned_by_spotproxy:
            _logger.warning("Cannot stop tunnel: not owned by spotproxy (PID %s)", info.pid)
            raise TunnelError(
                f"Port {self._config.bind_port} is occupied by process {info.pid}, "
                "not owned by spotproxy"
            )

        try:
            os.kill(info.pid, signal.SIGTERM)
            time.sleep(0.5)

            try:
                os.kill(info.pid, 0)
                os.kill(info.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

        except PermissionError:
            raise TunnelError(f"Cannot stop tunnel: permission denied for PID {info.pid}")

        clear_tunnel_metadata()
        self._clear_stderr()

    def restart(self, host: str, public_ip: str) -> None:
        """Restart tunnel to the specified host."""
        try:
            self.stop()
        except TunnelError:
            pass
        time.sleep(1)
        self.start(host, public_ip)
