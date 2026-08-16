"""Managed OpenSSH host-key policy for ephemeral Spot VMs."""

from __future__ import annotations

import logging
import subprocess

from ..config import SSHConfig
from ..diagnostics import format_command


_logger = logging.getLogger(__name__)


class HostKeyError(Exception):
    """Raised when deliberate known_hosts maintenance fails."""


class SSHHostKeyManager:
    """Apply accept-new while preserving normal changed-key rejection."""

    POLICY_OPTION = "StrictHostKeyChecking=accept-new"

    def __init__(self, config: SSHConfig) -> None:
        self._config = config

    def host_key_options(self) -> list[str]:
        _logger.debug("SSH host-key policy: accept-new")
        return ["-o", self.POLICY_OPTION]

    def known_hosts_target(self, host: str) -> str:
        if self._config.port == 22:
            return host
        return f"[{host}]:{self._config.port}"

    def remove_stale_entry(self, host: str, *, reason: str) -> None:
        target = self.known_hosts_target(host)
        command = ["ssh-keygen", "-R", target]
        _logger.debug(
            "Stale known_hosts entry requires cleanup reason=%s target=%s",
            reason,
            target,
        )
        _logger.debug("Executing: %s", format_command(command))
        result = subprocess.run(
            command, capture_output=True, text=True, check=False, timeout=10
        )
        _logger.debug(
            "ssh-keygen -R exit_code=%s stdout=%s stderr=%s",
            result.returncode,
            result.stdout.strip(),
            result.stderr.strip(),
        )
        if result.returncode != 0:
            raise HostKeyError(
                f"Could not remove stale known_hosts entry for {target}: "
                f"{result.stderr.strip() or result.stdout.strip()}"
            )
        _logger.debug("known_hosts cleanup succeeded target=%s", target)

    def connection_command(self, host: str, remote_command: str = "true") -> list[str]:
        return [
            "ssh",
            "-i", str(self._config.private_key),
            "-p", str(self._config.port),
            *self.host_key_options(),
            "-o", "BatchMode=yes",
            "-o", f"ConnectTimeout={self._config.probe_timeout}",
            f"{self._config.username}@{host}",
            remote_command,
        ]
