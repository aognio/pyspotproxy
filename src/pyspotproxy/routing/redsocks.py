"""Validation and lifecycle access for the system redsocks service."""

from __future__ import annotations

import logging
import re
import socket
import subprocess
from dataclasses import dataclass
from pathlib import Path

from ..config import RedsocksConfig, TunnelConfig
from ..runtime_options import PrivilegeUnavailable, PrivilegedRunner


_logger = logging.getLogger(__name__)


class RedsocksError(Exception):
    """Raised when the system redsocks service cannot be used."""


@dataclass(frozen=True)
class RedsocksConfigStatus:
    """Relevant parsed values and mismatches from redsocks.conf."""

    path: Path
    exists: bool
    configured: dict[str, str]
    mismatches: dict[str, tuple[str, str]]

    @property
    def matches(self) -> bool:
        return self.exists and not self.mismatches


@dataclass(frozen=True)
class RedsocksServiceStatus:
    """systemd state for redsocks.service."""

    installed: bool
    active: bool
    enabled: bool


class RedsocksManager:
    """Inspect and operate the single system-managed redsocks service."""

    SERVICE_NAME = "redsocks"

    def __init__(
        self,
        redsocks_config: RedsocksConfig,
        tunnel_config: TunnelConfig,
        config_path: str | Path = "/etc/redsocks.conf",
        allow_sudo: bool = True,
    ) -> None:
        self._config = redsocks_config
        self._tunnel_config = tunnel_config
        self._config_path = Path(config_path)
        self._privileged = PrivilegedRunner(allow_sudo=allow_sudo)

    def expected_values(self) -> dict[str, str]:
        return {
            "local_ip": self._config.bind_host,
            "local_port": str(self._config.bind_port),
            "ip": self._tunnel_config.bind_host,
            "port": str(self._tunnel_config.bind_port),
            "type": "socks5",
        }

    @staticmethod
    def _strip_comments(text: str) -> str:
        text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
        return re.sub(r"//.*?$", "", text, flags=re.MULTILINE)

    def _redsocks_block(self, text: str) -> str:
        cleaned = self._strip_comments(text)
        match = re.search(r"\bredsocks\s*\{", cleaned)
        if not match:
            return ""
        start = match.end()
        depth = 1
        for index in range(start, len(cleaned)):
            if cleaned[index] == "{":
                depth += 1
            elif cleaned[index] == "}":
                depth -= 1
                if depth == 0:
                    return cleaned[start:index]
        return ""

    def parse_configuration(self, text: str) -> dict[str, str]:
        block = self._redsocks_block(text)
        values: dict[str, str] = {}
        for key, value in re.findall(r"(?m)^\s*([A-Za-z_]+)\s*=\s*([^;]+);", block):
            values[key] = value.strip().strip('"').strip("'")
        return values

    def repair_configuration_text(self, text: str) -> str | None:
        """Update only existing relevant assignments in the redsocks block."""
        match = re.search(r"\bredsocks\s*\{", text)
        if not match:
            return None
        start = match.end()
        depth = 1
        end = None
        for index in range(start, len(text)):
            if text[index] == "{":
                depth += 1
            elif text[index] == "}":
                depth -= 1
                if depth == 0:
                    end = index
                    break
        if end is None:
            return None
        block = text[start:end]
        expected = self.expected_values()
        for key in expected:
            if not re.search(rf"(?m)^\s*{re.escape(key)}\s*=", self._strip_comments(block)):
                return None
        for key, value in expected.items():
            block = re.sub(
                rf"(?m)(^\s*{re.escape(key)}\s*=\s*)[^;]+(;)",
                rf"\g<1>{value}\2",
                block,
                count=1,
            )
        return text[:start] + block + text[end:]

    def inspect_configuration(self) -> RedsocksConfigStatus:
        if not self._config_path.exists():
            return RedsocksConfigStatus(self._config_path, False, {}, {
                key: (expected, "<missing>")
                for key, expected in self.expected_values().items()
            })
        try:
            configured = self.parse_configuration(self._config_path.read_text())
        except OSError as exc:
            _logger.debug("Could not read redsocks config %s: %s", self._config_path, exc)
            return RedsocksConfigStatus(self._config_path, False, {}, {})
        mismatches = {
            key: (expected, configured.get(key, "<missing>"))
            for key, expected in self.expected_values().items()
            if configured.get(key) != expected
        }
        _logger.debug(
            "Redsocks config path=%s configured=%s mismatches=%s",
            self._config_path,
            configured,
            mismatches,
        )
        return RedsocksConfigStatus(self._config_path, True, configured, mismatches)

    def service_status(self) -> RedsocksServiceStatus:
        installed = self._systemctl(["cat", "redsocks.service"]).returncode == 0
        active = installed and self._systemctl(["is-active", self.SERVICE_NAME]).stdout.strip() == "active"
        enabled = installed and self._systemctl(["is-enabled", self.SERVICE_NAME]).stdout.strip() == "enabled"
        _logger.debug(
            "redsocks.service active=%s enabled=%s installed=%s",
            active,
            enabled,
            installed,
        )
        return RedsocksServiceStatus(installed, active, enabled)

    def _systemctl(self, args: list[str]) -> subprocess.CompletedProcess[str]:
        command = ["systemctl", *args]
        _logger.debug("Executing system service command: %s", command)
        return subprocess.run(command, capture_output=True, text=True, check=False, timeout=10)

    def _systemctl_privileged(self, args: list[str]) -> subprocess.CompletedProcess[str]:
        try:
            command = self._privileged.command(["systemctl", *args])
        except PrivilegeUnavailable as exc:
            raise RedsocksError(str(exc)) from exc
        _logger.debug("Executing privileged system service command: %s", command)
        return subprocess.run(command, capture_output=True, text=True, check=False, timeout=10)

    def ensure_service(self) -> RedsocksServiceStatus:
        """Enable and start redsocks without spawning a competing process."""
        status = self.service_status()
        if not status.installed:
            raise RedsocksError("redsocks.service is not installed")
        if not status.enabled:
            result = self._systemctl_privileged(["enable", self.SERVICE_NAME])
            if result.returncode != 0:
                raise RedsocksError(f"Could not enable redsocks.service: {result.stderr.strip()}")
        if not status.active:
            result = self._systemctl_privileged(["start", self.SERVICE_NAME])
            if result.returncode != 0:
                raise RedsocksError(f"Could not start redsocks.service: {result.stderr.strip()}")
        return self.service_status()

    def restart_service(self) -> None:
        result = self._systemctl_privileged(["restart", self.SERVICE_NAME])
        if result.returncode != 0:
            raise RedsocksError(f"Could not restart redsocks.service: {result.stderr.strip()}")

    def is_listening(self) -> bool:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(1)
            listening = sock.connect_ex((self._config.bind_host, self._config.bind_port)) == 0
        _logger.debug(
            "Redsocks listener %s:%s listening=%s",
            self._config.bind_host,
            self._config.bind_port,
            listening,
        )
        return listening

    def listener_matches_service(self) -> bool:
        """Confirm the listener is a redsocks process using this config."""
        try:
            result = subprocess.run(
                self._privileged.command(["ss", "-tlnp", f"sport = :{self._config.bind_port}" ]),
                capture_output=True,
                text=True,
                check=False,
                timeout=5,
            )
            pids = re.findall(r"pid=(\d+)", result.stdout)
            for pid in pids:
                command = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").decode()
                executable = Path(command.split()[0]).name if command else ""
                if "redsocks" in executable and str(self._config_path) in command:
                    _logger.debug("Redsocks listener matches system service pid=%s", pid)
                    return True
        except (OSError, UnicodeDecodeError, subprocess.TimeoutExpired) as exc:
            _logger.debug("Could not verify redsocks listener process: %s", exc)
        return False

    def is_healthy(self) -> bool:
        configuration = self.inspect_configuration()
        service = self.service_status()
        listener = self.is_listening()
        process_matches = listener and self.listener_matches_service()
        healthy = configuration.matches and service.active and service.enabled and process_matches
        _logger.debug(
            "Redsocks healthy=%s config_matches=%s service_active=%s listener=%s",
            healthy,
            configuration.matches,
            service.active and service.enabled,
            process_matches,
        )
        return healthy

    def start(self) -> None:
        """Compatibility name: start the system service, never a private process."""
        self.ensure_service()

    def stop(self) -> None:
        """Deprecated no-op; PySpotProxy must not stop system redsocks."""
        _logger.debug("Ignoring redsocks stop request; systemd owns redsocks.service")
