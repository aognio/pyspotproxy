"""Read-only, end-to-end diagnostics for the managed SSH tunnel."""

from __future__ import annotations

import logging
import subprocess
from dataclasses import dataclass
from pathlib import Path

from ..config import ProxyConfig, SSHConfig, TunnelConfig
from ..proxy import ProxyChecker
from ..proxy.checker import ProxyStatus
from ..ssh import SSHProvisioner
from ..ssh.hostkeys import SSHHostKeyManager
from .ssh import ManagedTunnel, TunnelInfo


_logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class TunnelDiagnosis:
    classification: str
    info: TunnelInfo
    listener_pid: int | None = None
    listener_executable: str | None = None
    listener_user: str | None = None
    listener_command: tuple[str, ...] | None = None
    ssh_reachable: bool | None = None
    ssh_exit_code: int | None = None
    ssh_classification: str | None = None
    ssh_attempt: int | None = None
    vm_instance_id: str | None = None
    vm_previous_instance_id: str | None = None
    vm_identity_status: str = "UNKNOWN"
    ssh_stderr: str = ""
    known_hosts: str = "not checked"
    proxy: ProxyStatus | None = None
    cause: str | None = None


class TunnelDiagnoser:
    """Investigate a tunnel without creating or modifying one."""

    def __init__(
        self,
        ssh_config: SSHConfig,
        tunnel_config: TunnelConfig,
        proxy_config: ProxyConfig | None = None,
    ) -> None:
        self._ssh_config = ssh_config
        self._tunnel_config = tunnel_config
        self._proxy_config = proxy_config or ProxyConfig()

    def diagnose(
        self,
        current_vm_ip: str | None = None,
        *,
        vm_instance_id: str | None = None,
        previous_instance_id: str | None = None,
        vm_identity_status: str = "UNKNOWN",
    ) -> TunnelDiagnosis:
        _logger.debug(
            "TUNNEL diagnosis started endpoint=%s:%s current_vm=%s",
            self._tunnel_config.bind_host,
            self._tunnel_config.bind_port,
            current_vm_ip or "<none>",
        )
        managed = ManagedTunnel(self._ssh_config, self._tunnel_config)
        info = managed.status()
        listener = self._inspect_listener()
        classification = self._classify(info, listener, current_vm_ip)

        ssh_status = None
        if current_vm_ip:
            ssh_status = SSHProvisioner(self._ssh_config).test(current_vm_ip, read_only=True)

        proxy = None
        if info.running and info.owned_by_spotproxy and current_vm_ip:
            proxy = ProxyChecker(self._proxy_config, self._tunnel_config).check(current_vm_ip)

        known_hosts = self._known_hosts_state(current_vm_ip)
        cause = self._cause(classification, info, ssh_status, proxy, current_vm_ip)
        _logger.debug(
            "TUNNEL diagnosis classification=%s pid=%s target=%s cause=%s",
            classification, info.pid or "<none>", info.target_ip or "<none>", cause or "<none>",
        )
        return TunnelDiagnosis(
            classification=classification,
            info=info,
            listener_pid=listener[0] if listener else None,
            listener_executable=listener[1] if listener else None,
            listener_user=listener[2] if listener else None,
            listener_command=listener[3] if listener else None,
            ssh_reachable=ssh_status.reachable if ssh_status else None,
            ssh_exit_code=ssh_status.exit_code if ssh_status else None,
            ssh_classification=(ssh_status.classification.value if ssh_status else None),
            ssh_attempt=ssh_status.attempt if ssh_status else None,
            vm_instance_id=vm_instance_id,
            vm_previous_instance_id=previous_instance_id,
            vm_identity_status=vm_identity_status,
            ssh_stderr=ssh_status.stderr if ssh_status else "",
            known_hosts=known_hosts,
            proxy=proxy,
            cause=cause,
        )

    def _inspect_listener(self):
        """Return PID, executable, user, and command for the configured port."""
        try:
            result = subprocess.run(
                ["ss", "-ltnp", f"sport = :{self._tunnel_config.bind_port}"],
                capture_output=True, text=True, check=False, timeout=5,
            )
            import re
            match = re.search(r"pid=(\d+)", result.stdout)
            if not match:
                return None
            pid = int(match.group(1))
            command = None
            cmd_path = Path(f"/proc/{pid}/cmdline")
            if cmd_path.exists():
                command = tuple(part for part in cmd_path.read_text().split("\0") if part)
            executable = None
            try:
                executable = str(Path(f"/proc/{pid}/exe").resolve())
            except OSError:
                pass
            import pwd
            user = pwd.getpwuid(Path(f"/proc/{pid}").stat().st_uid).pw_name
            return pid, executable, user, command
        except (OSError, ValueError, subprocess.TimeoutExpired, KeyError):
            return None

    def _classify(self, info, listener, current_vm_ip: str | None) -> str:
        if not listener and not info.running:
            return "NONE"
        if info.owned_by_spotproxy:
            if current_vm_ip and info.target_ip != current_vm_ip:
                return "STALE_PYSPOTPROXY_TUNNEL"
            return "PYSPOTPROXY_TUNNEL"
        if current_vm_ip and listener and listener[3] and self._command_matches(listener[3], current_vm_ip):
            return "ADOPTABLE_MATCHING_TUNNEL"
        return "FOREIGN_PROCESS"

    def _command_matches(self, command: tuple[str, ...], current_vm_ip: str | None) -> bool:
        bind = f"{self._tunnel_config.bind_host}:{self._tunnel_config.bind_port}"
        target = f"{self._ssh_config.username}@{current_vm_ip}" if current_vm_ip else None
        return (
            Path(command[0]).name == "ssh"
            and "-N" in command
            and "-D" in command
            and bind in command
            and (target is None or target in command)
        )

    def _known_hosts_state(self, host: str | None) -> str:
        if not host:
            return "not checked"
        target = SSHHostKeyManager(self._ssh_config).known_hosts_target(host)
        result = subprocess.run(
            ["ssh-keygen", "-F", target], capture_output=True, text=True, check=False, timeout=10
        )
        if result.returncode == 0:
            return "entry present"
        if result.returncode == 1:
            return "no entry"
        return f"lookup failed: {result.stderr.strip()}"

    @staticmethod
    def _cause(classification, info, ssh_status, proxy, current_vm_ip):
        if classification == "NONE":
            if ssh_status and not ssh_status.reachable:
                causes = {
                    "HOST_KEY_CHANGED": "stale SSH host identity",
                    "AUTHENTICATION_FAILED": "SSH authentication failed",
                    "CONNECTION_REFUSED": "SSH connection refused; sshd may still be starting",
                    "CONNECTION_TIMEOUT": "SSH connection timed out",
                    "NETWORK_UNREACHABLE": "SSH network unreachable",
                    "PROCESS_TIMEOUT": "SSH probe process timed out",
                }
                classification_name = ssh_status.classification.value
                return f"SSH probe failed: {causes.get(classification_name, classification_name.lower())}"
            return "no persistent tunnel process"
        if classification == "FOREIGN_PROCESS":
            return "SOCKS port is occupied by a foreign process"
        if classification == "STALE_PYSPOTPROXY_TUNNEL":
            return f"tunnel target {info.target_ip} differs from current VM {current_vm_ip}"
        if proxy and not proxy.reachable:
            return proxy.error or "SOCKS proxy check failed"
        return None
