"""Redsocks manager for TCP redirect proxying."""

import logging
import os
import socket
import subprocess
import tempfile
import signal
from pathlib import Path

from ..config import RedsocksConfig, TunnelConfig
from ..diagnostics import format_command
from ..runtime import RuntimeError, get_runtime_paths


_logger = logging.getLogger(__name__)


class RedsocksError(Exception):
    """Raised when redsocks operations fail."""
    pass


class RedsocksManager:
    """Manages a redsocks process for transparent TCP redirection."""

    def __init__(
        self,
        redsocks_config: RedsocksConfig,
        tunnel_config: TunnelConfig,
    ) -> None:
        self._config = redsocks_config
        self._tunnel_config = tunnel_config
        self._process: subprocess.Popen | None = None
        self._runtime_paths = get_runtime_paths()
        self._config_path = self._runtime_paths.redsocks_config
        self._pid_path = self._runtime_paths.redsocks_pid

    def _generate_config(self) -> str:
        """Generate redsocks configuration."""
        return f"""base {{
    log_debug = off;
    log_info = off;
    daemon = on;
    user = {os.getenv("USER", "nobody")};
    group = {os.getenv("GROUP", "nogroup")};
    pidfile = "{self._pid_path}";
    redirector = iptables;
}}

redsocks {{
    local_ip = "{self._config.bind_host}";
    local_port = {self._config.bind_port};
    ip = "{self._tunnel_config.bind_host}";
    port = {self._tunnel_config.bind_port};
    type = socks5;
}}
"""

    def _ensure_config_dir(self) -> None:
        """Ensure the runtime directory exists.

        Raises:
            RedsocksError: If the runtime directory cannot be created.
        """
        try:
            self._runtime_paths.base_dir.mkdir(parents=True, exist_ok=True)
        except PermissionError as e:
            raise RedsocksError(
                f"Cannot create runtime directory: {self._runtime_paths.base_dir}\n"
                f"  Error: Permission denied"
            ) from e
        except OSError as e:
            raise RedsocksError(
                f"Cannot create runtime directory: {self._runtime_paths.base_dir}\n"
                f"  Error: {e}"
            ) from e

    def _capture_stderr(self) -> str:
        """Get stderr from the redsocks process if available."""
        if self._stderr_file:
            try:
                return Path(self._stderr_file).read_text().strip()
            except OSError:
                pass
        return ""

    def start(self) -> None:
        """Start redsocks process.

        Raises:
            RedsocksError: If redsocks cannot be started.
        """
        if self._process is not None and self._process.poll() is None:
            return

        try:
            self._ensure_config_dir()
        except RuntimeError as e:
            raise RedsocksError(
                f"Could not prepare SpotProxy runtime directory\n"
                f"  Path: {self._runtime_paths.base_dir}\n"
                f"  Error: {e}"
            ) from e

        config_content = self._generate_config()
        _logger.debug(
            "Redsocks decision: starting listener=%s:%s upstream_socks=%s:%s config=%s",
            self._config.bind_host,
            self._config.bind_port,
            self._tunnel_config.bind_host,
            self._tunnel_config.bind_port,
            self._config_path,
        )
        _logger.debug("Generated redsocks configuration:\n%s", config_content)
        try:
            self._config_path.write_text(config_content)
        except PermissionError as e:
            raise RedsocksError(
                f"Cannot write redsocks config: {self._config_path}\n"
                f"  Error: Permission denied"
            ) from e
        except OSError as e:
            raise RedsocksError(
                f"Cannot write redsocks config: {self._config_path}\n"
                f"  Error: {e}"
            ) from e

        stderr_fd, self._stderr_file = tempfile.mkstemp(suffix=".redsocks.stderr")
        os.close(stderr_fd)

        try:
            command = ["redsocks", "-c", str(self._config_path)]
            _logger.debug("Executing: %s", format_command(command))
            self._process = subprocess.Popen(
                command,
                stdout=subprocess.DEVNULL,
                stderr=stderr_fd,
            )
        except FileNotFoundError:
            os.unlink(self._stderr_file)
            self._stderr_file = None
            raise RedsocksError(
                "redsocks not found. Install with: sudo apt-get install redsocks"
            )
        except OSError as e:
            os.unlink(self._stderr_file)
            self._stderr_file = None
            raise RedsocksError(
                f"Failed to start redsocks: {e}"
            ) from e

        _logger.debug("Redsocks process started pid=%s", self._process.pid)

    def stop(self) -> None:
        """Stop redsocks process."""
        pid = self._process.pid if self._process is not None else self._read_pid()
        if pid is None:
            return

        if self._process is None and not self._is_owned_pid(pid):
            _logger.warning("Refusing to stop foreign redsocks process %s", pid)
            return

        _logger.debug("Stopping pyspotproxy-owned redsocks pid=%s", pid)

        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        except PermissionError as e:
            raise RedsocksError(f"Cannot stop redsocks process {pid}: {e}") from e

        if self._process is not None:
            try:
                self._process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._process.kill()
                self._process.wait()

        self._process = None
        try:
            self._pid_path.unlink(missing_ok=True)
        except OSError:
            pass

        if self._stderr_file:
            try:
                os.unlink(self._stderr_file)
            except OSError:
                pass
            self._stderr_file = None

    def is_listening(self) -> bool:
        """Check if redsocks is listening on the configured port."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1)
        try:
            result = sock.connect_ex((
                self._config.bind_host,
                self._config.bind_port,
            ))
            listening = result == 0
            _logger.debug(
                "Redsocks listener %s:%s listening=%s",
                self._config.bind_host,
                self._config.bind_port,
                listening,
            )
            return listening
        finally:
            sock.close()

    def restart(self) -> None:
        """Restart redsocks process."""
        self.stop()
        self.start()

    def _read_pid(self) -> int | None:
        try:
            return int(self._pid_path.read_text().strip())
        except (OSError, ValueError):
            return None

    def _is_owned_pid(self, pid: int) -> bool:
        try:
            command = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").decode()
        except (OSError, UnicodeDecodeError):
            return False
        return "redsocks" in command and str(self._config_path) in command
