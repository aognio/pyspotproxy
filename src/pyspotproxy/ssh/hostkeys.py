"""Managed OpenSSH host-key policy for ephemeral Spot VMs."""

from __future__ import annotations

import logging
import subprocess
from dataclasses import dataclass
from enum import StrEnum

from ..config import SSHConfig
from ..diagnostics import format_command


_logger = logging.getLogger(__name__)


class HostKeyError(Exception):
    """Raised when deliberate known_hosts maintenance fails."""


class HostKeyRepairReason(StrEnum):
    NOT_NEEDED = "NOT_NEEDED"
    SAFE_NEW_VM = "SAFE_NEW_VM"
    SAFE_REPLACED_VM = "SAFE_REPLACED_VM"
    UNSAFE_SAME_VM = "UNSAFE_SAME_VM"
    UNSAFE_IDENTITY_UNKNOWN = "UNSAFE_IDENTITY_UNKNOWN"


@dataclass(frozen=True)
class HostKeyRepairDecision:
    required: bool
    safe: bool
    reason: HostKeyRepairReason
    host: str
    previous_instance_id: str | None = None
    current_instance_id: str | None = None
    vm_identity_classification: str = "UNKNOWN"
    ssh_classification: str | None = None


def decide_host_key_repair(
    host: str,
    *,
    vm_identity_classification: str,
    current_instance_id: str | None,
    previous_instance_id: str | None = None,
    ssh_classification: str | None = None,
) -> HostKeyRepairDecision:
    """Make the sole safety decision for known_hosts mutation."""
    identity = vm_identity_classification.upper()
    ssh_class = getattr(ssh_classification, "value", ssh_classification)
    if ssh_class != "HOST_KEY_CHANGED" and identity not in {"NEW", "REPLACED"}:
        return HostKeyRepairDecision(
            required=False,
            safe=False,
            reason=HostKeyRepairReason.NOT_NEEDED,
            host=host,
            previous_instance_id=previous_instance_id,
            current_instance_id=current_instance_id,
            vm_identity_classification=identity,
            ssh_classification=ssh_class,
        )
    if identity == "NEW" and current_instance_id:
        reason = HostKeyRepairReason.SAFE_NEW_VM
    elif identity == "REPLACED" and previous_instance_id and current_instance_id:
        reason = HostKeyRepairReason.SAFE_REPLACED_VM
    elif identity == "UNCHANGED":
        reason = HostKeyRepairReason.UNSAFE_SAME_VM
    else:
        reason = HostKeyRepairReason.UNSAFE_IDENTITY_UNKNOWN
    safe = reason in {
        HostKeyRepairReason.SAFE_NEW_VM,
        HostKeyRepairReason.SAFE_REPLACED_VM,
    }
    return HostKeyRepairDecision(
        required=True,
        safe=safe,
        reason=reason,
        host=host,
        previous_instance_id=previous_instance_id,
        current_instance_id=current_instance_id,
        vm_identity_classification=identity,
        ssh_classification=ssh_class,
    )


class SSHHostKeyManager:
    """Apply accept-new while preserving normal changed-key rejection."""

    POLICY_OPTION = "StrictHostKeyChecking=accept-new"

    def __init__(self, config: SSHConfig) -> None:
        self._config = config

    def host_key_options(self) -> list[str]:
        _logger.debug("SSH host-key policy: accept-new")
        return ["-o", self.POLICY_OPTION]

    def read_only_host_key_options(self) -> list[str]:
        _logger.debug("SSH host-key policy: strict read-only")
        return ["-o", "StrictHostKeyChecking=yes"]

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

    def repair(self, decision: HostKeyRepairDecision) -> None:
        if not decision.required:
            return
        if not decision.safe:
            raise HostKeyError(
                f"Refusing automatic host-key replacement: {decision.reason.value}"
            )
        _logger.info(
            "SSH_HOST_IDENTITY_REFRESH decision=%s host=%s previous_instance_id=%s current_instance_id=%s",
            decision.reason.value,
            decision.host,
            decision.previous_instance_id or "<none>",
            decision.current_instance_id or "<none>",
        )
        self.remove_stale_entry(
            decision.host,
            reason=f"safe repair decision {decision.reason.value}",
        )

    def connection_command(
        self,
        host: str,
        remote_command: str = "true",
        *,
        read_only: bool = False,
    ) -> list[str]:
        return [
            "ssh",
            "-i", str(self._config.private_key),
            "-p", str(self._config.port),
            *(self.read_only_host_key_options() if read_only else self.host_key_options()),
            "-o", "BatchMode=yes",
            "-o", f"ConnectTimeout={self._config.probe_timeout}",
            f"{self._config.username}@{host}",
            remote_command,
        ]
