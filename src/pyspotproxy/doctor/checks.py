"""Diagnostic checks for the doctor module."""

import os
import platform
import socket
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

import pwd

from .listener import (
    ListenerInspector,
    RedsocksDiagnoser,
    SOCKSTunnelDiagnoser,
    SudoPrivilegeEscalator,
)
from .models import (
    DoctorCheck,
    DoctorCheckStatus,
    ListenerDiagnosis,
    ListenerKind,
    RedsocksDiagnosis,
    RedsocksState,
)
from ..config import ProxyConfig, RedsocksConfig, TunnelConfig
from ..routing.redsocks import RedsocksManager
from ..routing.nftables import NftablesRouter
from ..routing.transparent import TransparentPathProbe
from ..proxy.checker import ProxyChecker
from ..runtime_options import PrivilegeUnavailable
from ..ssh.hostkeys import decide_host_key_repair


@dataclass(frozen=True)
class CheckContext:
    """Context passed to all checks - contains configuration and dependencies."""
    ssh_private_key: Path
    ssh_public_key: Path
    tunnel_bind_host: str
    tunnel_bind_port: int
    redsocks_bind_host: str
    redsocks_bind_port: int
    routing_users: tuple[str, ...]
    routing_ports: tuple[int, ...]
    redsocks_config_path: str = "/etc/redsocks.conf"
    vm_public_ip: str | None = None
    vm_name: str | None = None
    vm_instance_id: str | None = None
    vm_previous_instance_id: str | None = None
    vm_identity_status: str = "UNKNOWN"
    ssh_username: str = "root"
    ssh_port: int = 22
    supervisor_running: bool = False
    routing_active: bool = False
    proxy_check_url: str = "https://ifconfig.me/ip"
    proxy_check_timeout: int = 10
    verbose: bool = False
    allow_sudo: bool = False


class Check:
    """Base class for diagnostic checks."""

    def __init__(self, name: str, category: str) -> None:
        self.name = name
        self.category = category

    def run(self, ctx: CheckContext) -> DoctorCheck:
        """Run the check. Must be implemented by subclasses."""
        raise NotImplementedError


class OperatingSystemCheck(Check):
    """Check that the system is Linux."""

    def __init__(self) -> None:
        super().__init__("Operating system", "System")

    def run(self, ctx: CheckContext) -> DoctorCheck:
        system = platform.system()
        if system == "Linux":
            distro = self._get_distro()
            return DoctorCheck(
                name=self.name,
                category=self.category,
                status=DoctorCheckStatus.OK,
                message=f"Linux ({distro})",
                fixable=False,
            )
        elif system == "Darwin":
            return DoctorCheck(
                name=self.name,
                category=self.category,
                status=DoctorCheckStatus.ERROR,
                message="macOS detected. SpotProxy routing requires Linux.",
                fixable=False,
            )
        else:
            return DoctorCheck(
                name=self.name,
                category=self.category,
                status=DoctorCheckStatus.ERROR,
                message=f"Unsupported OS: {system}",
                fixable=False,
            )

    def _get_distro(self) -> str:
        """Get the distribution name."""
        try:
            if os.path.exists("/etc/os-release"):
                with open("/etc/os-release") as f:
                    for line in f:
                        if line.startswith("PRETTY_NAME="):
                            return line.split("=", 1)[1].strip().strip('"')
        except Exception:
            pass
        return platform.release()


class ExecutableCheck(Check):
    """Check for required executables."""

    def __init__(self, name: str, executable: str, category: str = "System") -> None:
        super().__init__(name, category)
        self.executable = executable

    def run(self, ctx: CheckContext) -> DoctorCheck:
        import shutil
        path = shutil.which(self.executable)
        if path:
            return DoctorCheck(
                name=self.name,
                category=self.category,
                status=DoctorCheckStatus.OK,
                message=f"{path}",
                fixable=False,
            )
        else:
            fixable = self.executable in ("redsocks", "nft", "ssh")
            return DoctorCheck(
                name=self.name,
                category=self.category,
                status=DoctorCheckStatus.ERROR,
                message="not installed",
                fixable=fixable,
            )


class NftablesVersionCheck(Check):
    """Check nftables version and functionality."""

    def __init__(self) -> None:
        super().__init__("nftables functional", "System")

    def run(self, ctx: CheckContext) -> DoctorCheck:
        try:
            result = subprocess.run(
                ["nft", "--version"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if result.returncode == 0:
                version = result.stdout.strip()
                return DoctorCheck(
                    name=self.name,
                    category=self.category,
                    status=DoctorCheckStatus.OK,
                    message=version,
                    fixable=False,
                )
            else:
                return DoctorCheck(
                    name=self.name,
                    category=self.category,
                    status=DoctorCheckStatus.ERROR,
                    message="nft command failed",
                    fixable=False,
                )
        except FileNotFoundError:
            return DoctorCheck(
                name=self.name,
                category=self.category,
                status=DoctorCheckStatus.ERROR,
                message="nft not installed",
                fixable=True,
            )
        except subprocess.TimeoutExpired:
            return DoctorCheck(
                name=self.name,
                category=self.category,
                status=DoctorCheckStatus.WARNING,
                message="nft version check timed out",
                fixable=False,
            )
        except Exception as e:
            return DoctorCheck(
                name=self.name,
                category=self.category,
                status=DoctorCheckStatus.ERROR,
                message=f"nft check failed: {e}",
                fixable=False,
            )


class RedsocksCheck(Check):
    """Check redsocks executable."""

    def __init__(self) -> None:
        super().__init__("redsocks", "System")

    def run(self, ctx: CheckContext) -> DoctorCheck:
        import shutil
        path = shutil.which("redsocks")
        if not path:
            return DoctorCheck(
                name=self.name,
                category=self.category,
                status=DoctorCheckStatus.ERROR,
                message="Package/executable is not installed.",
                fixable=True,
            )

        version_msg = path
        try:
            result = subprocess.run(
                ["redsocks", "-h"],
                capture_output=True,
                text=True,
                timeout=2,
            )
            if result.returncode == 0:
                first_line = result.stdout.split("\n")[0] if result.stdout else ""
                if first_line:
                    version_msg = f"{path} - {first_line}"
        except Exception:
            pass

        return DoctorCheck(
            name=self.name,
            category=self.category,
            status=DoctorCheckStatus.OK,
            message=version_msg,
            fixable=False,
        )


class SudoCheck(Check):
    """Check that sudo is available."""

    def __init__(self) -> None:
        super().__init__("sudo", "System")

    def run(self, ctx: CheckContext) -> DoctorCheck:
        import shutil
        path = shutil.which("sudo")
        if path:
            return DoctorCheck(
                name=self.name,
                category=self.category,
                status=DoctorCheckStatus.OK,
                message=path,
                fixable=False,
            )
        else:
            return DoctorCheck(
                name=self.name,
                category=self.category,
                status=DoctorCheckStatus.ERROR,
                message="sudo is not installed",
                fixable=False,
            )


class SSHPrivateKeyCheck(Check):
    """Check SSH private key."""

    def __init__(self) -> None:
        super().__init__("Private key", "SSH")

    def run(self, ctx: CheckContext) -> DoctorCheck:
        path = ctx.ssh_private_key
        path_str = str(path)

        if not path.exists():
            return DoctorCheck(
                name=self.name,
                category=self.category,
                status=DoctorCheckStatus.ERROR,
                message=f"{path_str} does not exist",
                fixable=False,
            )

        if not path.is_file():
            return DoctorCheck(
                name=self.name,
                category=self.category,
                status=DoctorCheckStatus.ERROR,
                message=f"{path_str} is not a regular file",
                fixable=False,
            )

        if not os.access(path, os.R_OK):
            return DoctorCheck(
                name=self.name,
                category=self.category,
                status=DoctorCheckStatus.ERROR,
                message=f"{path_str} is not readable",
                fixable=False,
            )

        mode = path.stat().st_mode
        perm_bits = stat.S_IMODE(mode)
        unsafe_bits = stat.S_IWGRP | stat.S_IWOTH
        if perm_bits & unsafe_bits:
            return DoctorCheck(
                name=self.name,
                category=self.category,
                status=DoctorCheckStatus.WARNING,
                message=f"{path_str} has unsafe permissions (run: chmod 600 {path_str})",
                fixable=True,
            )

        return DoctorCheck(
            name=self.name,
            category=self.category,
            status=DoctorCheckStatus.OK,
            message=path_str,
            fixable=False,
        )


class SSHPublicKeyCheck(Check):
    """Check SSH public key."""

    def __init__(self) -> None:
        super().__init__("Public key", "SSH")

    def run(self, ctx: CheckContext) -> DoctorCheck:
        path = ctx.ssh_public_key
        path_str = str(path)

        if not path.exists():
            return DoctorCheck(
                name=self.name,
                category=self.category,
                status=DoctorCheckStatus.ERROR,
                message=f"{path_str} does not exist",
                fixable=False,
            )

        if not path.is_file():
            return DoctorCheck(
                name=self.name,
                category=self.category,
                status=DoctorCheckStatus.ERROR,
                message=f"{path_str} is not a regular file",
                fixable=False,
            )

        if not os.access(path, os.R_OK):
            return DoctorCheck(
                name=self.name,
                category=self.category,
                status=DoctorCheckStatus.ERROR,
                message=f"{path_str} is not readable",
                fixable=False,
            )

        return DoctorCheck(
            name=self.name,
            category=self.category,
            status=DoctorCheckStatus.OK,
            message=path_str,
            fixable=False,
        )


class RoutingUserCheck(Check):
    """Check that a configured routing user exists locally."""

    def __init__(self, username: str) -> None:
        super().__init__(username, "Routing")
        self.username = username

    def run(self, ctx: CheckContext) -> DoctorCheck:
        try:
            pwd_entry = pwd.getpwnam(self.username)
            return DoctorCheck(
                name=self.username,
                category=self.category,
                status=DoctorCheckStatus.OK,
                message=f"UID {pwd_entry.pw_uid}",
                fixable=False,
            )
        except KeyError:
            return DoctorCheck(
                name=self.username,
                category=self.category,
                status=DoctorCheckStatus.ERROR,
                message="local user does not exist",
                fixable=False,
            )


class SupervisorCheck(Check):
    """Report whether the lifecycle supervisor is running."""

    def __init__(self) -> None:
        super().__init__("Supervisor", "Runtime")

    def run(self, ctx: CheckContext) -> DoctorCheck:
        from ..runtime import get_runtime_paths

        paths = get_runtime_paths()
        if ctx.supervisor_running:
            try:
                pid = paths.supervisor_pid.read_text().strip()
            except OSError:
                pid = "unknown"
            return DoctorCheck(
                name=self.name,
                category=self.category,
                status=DoctorCheckStatus.OK,
                message=f"running (PID {pid})",
            )
        return DoctorCheck(
            name=self.name,
            category=self.category,
            status=DoctorCheckStatus.INFO,
            message="stopped",
        )


class SOCKSPortCheck(Check):
    """Check if the SOCKS tunnel port is available and classify the owner."""

    def __init__(self) -> None:
        super().__init__("SOCKS tunnel", "Runtime")

    def run(self, ctx: CheckContext) -> DoctorCheck:
        privileger = SudoPrivilegeEscalator(allow_sudo=ctx.allow_sudo)
        diagnoser = SOCKSTunnelDiagnoser(
            bind_host=ctx.tunnel_bind_host,
            bind_port=ctx.tunnel_bind_port,
            privileger=privileger,
        )

        diagnosis = diagnoser.diagnose()
        return self._make_check(ctx, diagnosis)

    def _make_check(self, ctx: CheckContext, diagnosis: ListenerDiagnosis) -> DoctorCheck:
        """Convert diagnosis result to DoctorCheck."""
        details: list[str] = []
        addr = f"{ctx.tunnel_bind_host}:{ctx.tunnel_bind_port}"

        match diagnosis.kind:
            case ListenerKind.FREE:
                return DoctorCheck(
                    name=self.name,
                    category=self.category,
                    status=DoctorCheckStatus.OK,
                    message=f"{addr} free",
                    fixable=False,
                )

            case ListenerKind.SSH_SOCKS_TUNNEL:
                listener = diagnosis.listener
                if listener:
                    details.append(f"PID        {listener.pid or 'N/A'}")
                    details.append(f"User       {listener.username or 'N/A'}")
                    if listener.executable:
                        details.append(f"Binary     {listener.executable}")
                    if listener.command:
                        cmd_short = " ".join(listener.command[:6])
                        if len(cmd_short) > 60:
                            cmd_short = cmd_short[:60] + "..."
                        details.append(f"Command    {cmd_short}")
                return DoctorCheck(
                    name=self.name,
                    category=self.category,
                    status=DoctorCheckStatus.OK,
                    message=f"{addr} OpenSSH dynamic tunnel",
                    fixable=False,
                    details=tuple(details),
                )

            case ListenerKind.OTHER_PROCESS:
                listener = diagnosis.listener
                if listener:
                    details.append(f"PID        {listener.pid or 'N/A'}")
                    details.append(f"Process    {listener.process_name or 'N/A'}")
                    details.append(f"User       {listener.username or 'N/A'}")
                    if listener.executable:
                        details.append(f"Binary     {listener.executable}")
                return DoctorCheck(
                    name=self.name,
                    category=self.category,
                    status=DoctorCheckStatus.ERROR,
                    message=f"{addr} occupied by unexpected process",
                    fixable=False,
                    details=tuple(details),
                )

            case ListenerKind.UNIDENTIFIED:
                if diagnosis.permission_limited:
                    return DoctorCheck(
                        name=self.name,
                        category=self.category,
                        status=DoctorCheckStatus.WARNING,
                        message=f"{addr} occupied (owner hidden without elevated privileges)",
                        fixable=False,
                    )
                return DoctorCheck(
                    name=self.name,
                    category=self.category,
                    status=DoctorCheckStatus.ERROR,
                    message=f"{addr} occupied by unknown process",
                    fixable=False,
                )


class RedsocksPortCheck(Check):
    """Check if the redsocks port is available and classify the owner."""

    def __init__(self) -> None:
        super().__init__("Redsocks", "Runtime")

    def run(self, ctx: CheckContext) -> DoctorCheck:
        privileger = SudoPrivilegeEscalator(allow_sudo=ctx.allow_sudo)
        diagnoser = RedsocksDiagnoser(
            bind_host=ctx.redsocks_bind_host,
            bind_port=ctx.redsocks_bind_port,
            pyspotproxy_config_path=ctx.redsocks_config_path,
            privileger=privileger,
        )

        diagnosis = diagnoser.diagnose()
        full_diagnosis = diagnoser.diagnose_full()
        manager = RedsocksManager(
            RedsocksConfig(ctx.redsocks_bind_host, ctx.redsocks_bind_port),
            TunnelConfig(ctx.tunnel_bind_host, ctx.tunnel_bind_port),
            config_path=ctx.redsocks_config_path,
            allow_sudo=ctx.allow_sudo,
        )
        return self._make_check(
            ctx,
            diagnosis,
            full_diagnosis,
            manager.inspect_configuration(),
        )

    def _make_check(
        self,
        ctx: CheckContext,
        diagnosis: RedsocksDiagnosis,
        full_diagnosis: ListenerDiagnosis,
        config_status,
    ) -> DoctorCheck:
        """Convert diagnosis result to DoctorCheck."""
        details: list[str] = []
        addr = f"{ctx.redsocks_bind_host}:{ctx.redsocks_bind_port}"

        match diagnosis.state:
            case RedsocksState.FREE:
                service = diagnosis.systemd_service
                if not config_status.matches:
                    return DoctorCheck(
                        name=self.name,
                        category=self.category,
                        status=DoctorCheckStatus.ERROR,
                        message="Redsocks configuration mismatch",
                        fixable=True,
                        details=self._config_details(config_status),
                    )
                if service and not service.is_active:
                    return DoctorCheck(
                        name=self.name,
                        category=self.category,
                        status=DoctorCheckStatus.WARNING,
                        message="Redsocks service stopped",
                        fixable=True,
                        details=self._service_details(service),
                    )
                if service and (service.is_active or service.is_enabled):
                    details.append(
                        "Service    redsocks.service ("
                        + ", ".join(
                            part for part, enabled in (
                                ("active", service.is_active),
                                ("enabled", service.is_enabled),
                            ) if enabled
                        )
                        + ")"
                    )
                    return DoctorCheck(
                        name=self.name,
                        category=self.category,
                        status=DoctorCheckStatus.WARNING,
                        message=f"{addr} listener absent; redsocks.service is active",
                        fixable=True,
                        details=tuple(details),
                    )
                return DoctorCheck(
                    name=self.name,
                    category=self.category,
                    status=DoctorCheckStatus.OK,
                    message=f"{addr} free",
                    fixable=False,
                )

            case RedsocksState.PYSPOTPROXY_REDSOCKS:
                listener = diagnosis.listener
                if listener:
                    details.append(f"PID        {listener.pid or 'N/A'}")
                    details.append(f"User       {listener.username or 'N/A'}")
                    if listener.executable:
                        details.append(f"Binary     {listener.executable}")
                    details.append(f"Config     {listener.config_path or 'N/A'}")
                return DoctorCheck(
                    name=self.name,
                    category=self.category,
                    status=DoctorCheckStatus.ERROR,
                    message="Private pyspotproxy redsocks process detected; systemd service is required",
                    fixable=False,
                    details=tuple(details),
                )

            case RedsocksState.SYSTEM_REDSOCKS:
                listener = diagnosis.listener
                service = diagnosis.systemd_service
                if not config_status.matches:
                    return DoctorCheck(
                        name=self.name,
                        category=self.category,
                        status=DoctorCheckStatus.ERROR,
                        message="Redsocks configuration mismatch",
                        fixable=True,
                        details=self._config_details(config_status),
                    )
                if listener:
                    details.append(f"PID        {listener.pid or 'N/A'}")
                    details.append(f"User       {listener.username or 'N/A'}")
                    if listener.executable:
                        details.append(f"Binary     {listener.executable}")
                    details.append(f"Config     {listener.config_path or '/etc/redsocks.conf'}")
                    if listener.ppid == 1:
                        details.append("Parent     PID 1 (systemd)")
                details.extend(self._service_details(service))
                details.append(
                    f"Upstream   socks5://{ctx.tunnel_bind_host}:{ctx.tunnel_bind_port}"
                )
                return DoctorCheck(
                    name=self.name,
                    category=self.category,
                    status=(
                        DoctorCheckStatus.OK
                        if service and service.is_active and service.is_enabled
                        else DoctorCheckStatus.WARNING
                    ),
                    message=(
                        f"{addr} listening"
                        if service and service.is_active and service.is_enabled
                        else (
                            "Redsocks service not enabled"
                            if service and service.is_active
                            else "Redsocks service stopped"
                        )
                    ),
                    fixable=not (service and service.is_active and service.is_enabled),
                    details=tuple(details),
                )

            case RedsocksState.OTHER_PROCESS:
                listener = diagnosis.listener
                if listener:
                    details.append(f"PID        {listener.pid or 'N/A'}")
                    details.append(f"Process    {listener.process_name or 'N/A'}")
                    details.append(f"User       {listener.username or 'N/A'}")
                    if listener.executable:
                        details.append(f"Binary     {listener.executable}")
                    if listener.command:
                        cmd_short = " ".join(listener.command[:5])
                        if len(cmd_short) > 50:
                            cmd_short = cmd_short[:50] + "..."
                        details.append(f"Command    {cmd_short}")
                return DoctorCheck(
                    name=self.name,
                    category=self.category,
                    status=DoctorCheckStatus.ERROR,
                    message=f"{addr} occupied by unrelated process",
                    fixable=False,
                    details=tuple(details),
                )

            case RedsocksState.UNKNOWN_PROCESS:
                if full_diagnosis.permission_limited:
                    return DoctorCheck(
                        name=self.name,
                        category=self.category,
                        status=DoctorCheckStatus.WARNING,
                        message=f"{addr} occupied (owner hidden without elevated privileges)",
                        fixable=False,
                        details=("Elevated privileges required to identify the owning process.",),
                    )
                listener = diagnosis.listener
                if listener:
                    details.append(f"PID        {listener.pid or 'N/A'}")
                    details.append(f"User       {listener.username or 'N/A'}")
                return DoctorCheck(
                    name=self.name,
                    category=self.category,
                    status=DoctorCheckStatus.WARNING,
                    message=f"{addr} occupied by unidentified redsocks",
                    fixable=False,
                    details=tuple(details),
                )

    @staticmethod
    def _config_details(config_status) -> tuple[str, ...]:
        details = [f"Config     {config_status.path}"]
        for key, (expected, configured) in config_status.mismatches.items():
            details.append(f"{key:<10} expected {expected}")
            details.append(f"{'':10} configured {configured}")
        return tuple(details)

    @staticmethod
    def _service_details(service) -> list[str]:
        if not service:
            return []
        state = ", ".join(
            part
            for part, enabled in (
                ("active", service.is_active),
                ("enabled", service.is_enabled),
            )
            if enabled
        ) or "stopped, disabled"
        return [f"Service    redsocks.service ({state})"]


class RoutingPortsCheck(Check):
    """Check that routing ports are valid."""

    def __init__(self, ports: tuple[int, ...]) -> None:
        super().__init__("Routing ports", "Routing")
        self.ports = ports

    def run(self, ctx: CheckContext) -> DoctorCheck:
        valid = all(1 <= p <= 65535 for p in self.ports)
        if valid:
            return DoctorCheck(
                name=self.name,
                category=self.category,
                status=DoctorCheckStatus.OK,
                message=", ".join(str(p) for p in self.ports),
                fixable=False,
            )
        else:
            return DoctorCheck(
                name=self.name,
                category=self.category,
                status=DoctorCheckStatus.ERROR,
                message=f"Invalid ports: {self.ports}",
                fixable=False,
            )


class MonitoringIntervalCheck(Check):
    """Check monitoring interval is positive."""

    def __init__(self, interval: int) -> None:
        super().__init__("Monitoring interval", "Configuration")
        self.interval = interval

    def run(self, ctx: CheckContext) -> DoctorCheck:
        if self.interval > 0:
            return DoctorCheck(
                name=self.name,
                category=self.category,
                status=DoctorCheckStatus.OK,
                message=f"{self.interval} seconds",
                fixable=False,
            )
        else:
            return DoctorCheck(
                name=self.name,
                category=self.category,
                status=DoctorCheckStatus.ERROR,
                message="Monitoring interval must be positive",
                fixable=False,
            )


class SSHConfigCheck(Check):
    """Check SSH configuration values."""

    def __init__(self, timeout: int, retry_interval: int, probe_timeout: int = 3) -> None:
        super().__init__("SSH timing", "Configuration")
        self.timeout = timeout
        self.retry_interval = retry_interval
        self.probe_timeout = probe_timeout

    def run(self, ctx: CheckContext) -> DoctorCheck:
        errors = []
        if self.timeout <= 0:
            errors.append("ready_timeout must be positive")
        if self.retry_interval <= 0:
            errors.append("retry_interval must be positive")
        if self.probe_timeout <= 0:
            errors.append("probe_timeout must be positive")
        if self.timeout < self.retry_interval:
            errors.append("ready_timeout should be >= retry_interval")

        if errors:
            return DoctorCheck(
                name=self.name,
                category=self.category,
                status=DoctorCheckStatus.ERROR,
                message="; ".join(errors),
                fixable=False,
            )
        return DoctorCheck(
            name=self.name,
            category=self.category,
            status=DoctorCheckStatus.OK,
                message=f"timeout={self.timeout}s, retry={self.retry_interval}s, probe={self.probe_timeout}s",
            fixable=False,
        )


def get_all_checks(ctx: CheckContext) -> list[Check]:
    """Get all diagnostic checks to run."""
    checks: list[Check] = []

    checks.append(OperatingSystemCheck())
    checks.append(ExecutableCheck("OpenSSH", "ssh"))
    checks.append(NftablesVersionCheck())
    checks.append(RedsocksCheck())
    checks.append(ExecutableCheck("sudo", "sudo"))

    checks.append(SSHPrivateKeyCheck())
    checks.append(SSHPublicKeyCheck())
    checks.append(SupervisorCheck())

    for username in ctx.routing_users:
        checks.append(RoutingUserCheck(username))

    checks.append(SOCKSPortCheck())
    checks.append(RedsocksPortCheck())
    checks.append(RoutingPortsCheck(ctx.routing_ports))
    checks.append(RoutingPolicyCheck())
    checks.append(ManagedTunnelHealthCheck())

    return checks


class RoutingPolicyCheck(Check):
    """Inspect fail-closed nftables policy and the UID-specific data path."""

    def __init__(self) -> None:
        super().__init__("Leak protection", "Routing")

    def run(self, ctx: CheckContext) -> DoctorCheck:
        router = NftablesRouter(allow_sudo=ctx.allow_sudo)
        try:
            policy = router.inspect_policy(ctx.routing_ports, ctx.redsocks_bind_port)
        except PrivilegeUnavailable:
            return DoctorCheck(
                name=self.name, category=self.category,
                status=DoctorCheckStatus.WARNING,
                message="unverified (nftables inspection requires privilege)",
                details=("Hint           rerun with --sudo", "DNS              direct/system resolver"),
            )
        details = [
            f"IPv4 TCP 80/443  {'proxied' if policy.ipv4_web_proxy else 'NOT PROXIED'}",
            f"QUIC UDP/443     {'blocked' if policy.quic_blocked else 'NOT BLOCKED'}",
            f"IPv6 bypass      {'blocked' if policy.ipv6_blocked else 'NOT BLOCKED'}",
            "DNS              direct/system resolver",
        ]
        if not ctx.routing_active:
            return DoctorCheck(
                name=self.name, category=self.category,
                status=DoctorCheckStatus.INFO,
                message="disabled (no routed users currently active)",
                details=tuple(details),
            )
        if not policy.healthy:
            return DoctorCheck(
                name=self.name, category=self.category,
                status=DoctorCheckStatus.ERROR,
                message="routing policy degraded",
                fixable=bool(ctx.supervisor_running),
                details=tuple(details + [f"Missing         {item}" for item in policy.missing]),
            )

        if not ctx.vm_public_ip or not ctx.routing_users:
            return DoctorCheck(
                name=self.name, category=self.category,
                status=DoctorCheckStatus.OK,
                message="web routing and leak protection installed",
                details=tuple(details),
            )

        # The explicit SOCKS check is the control path; the following request
        # is intentionally made as the routed UID to exercise nftables+redsocks.
        proxy = ProxyChecker(
            ProxyConfig(ctx.proxy_check_url, ctx.proxy_check_timeout),
            TunnelConfig(ctx.tunnel_bind_host, ctx.tunnel_bind_port),
        ).check(ctx.vm_public_ip)
        if proxy.reachable and proxy.observed_ip == ctx.vm_public_ip:
            details.append(f"SOCKS exit       {proxy.observed_ip}")
        else:
            details.append("SOCKS exit       unavailable")
        for username in ctx.routing_users:
            result = TransparentPathProbe(allow_sudo=ctx.allow_sudo).probe(
                username, ctx.proxy_check_url, ctx.vm_public_ip, timeout=min(ctx.proxy_check_timeout, 10)
            )
            details.append(f"{username} transparent {result.classification}")
            if result.classification == "LEAK_DETECTED":
                details.extend((f"Expected IP      {ctx.vm_public_ip}", f"Observed IP      {result.observed_ip}"))
                return DoctorCheck(
                    name=self.name, category=self.category, status=DoctorCheckStatus.ERROR,
                    message="LEAK DETECTED: transparent path exit IP mismatch", fixable=False,
                    details=tuple(details),
                )
            if not result.success:
                likely = "; likely redsocks transparent path failure" if proxy.reachable else ""
                return DoctorCheck(
                    name=self.name, category=self.category, status=DoctorCheckStatus.ERROR,
                    message=f"TRANSPARENT_PATH_FAILED{likely}",
                    fixable=proxy.reachable and result.classification == "TRANSPARENT_PATH_FAILED",
                    details=tuple(details),
                )
        return DoctorCheck(
            name=self.name, category=self.category, status=DoctorCheckStatus.OK,
            message="web routing and transparent path verified", details=tuple(details),
        )


class ManagedTunnelHealthCheck(Check):
    """Check if the managed persistent tunnel is healthy."""

    def __init__(self) -> None:
        super().__init__("Tunnel", "Runtime")

    def run(self, ctx: CheckContext) -> DoctorCheck:
        try:
            from ..tunnel.diagnostics import TunnelDiagnoser
            from ..config import SSHConfig, TunnelConfig
            from ..config import ProxyConfig

            ssh_config = SSHConfig(
                private_key=ctx.ssh_private_key,
                public_key=ctx.ssh_public_key,
                username=ctx.ssh_username,
                port=ctx.ssh_port,
            )
            tunnel_config = TunnelConfig(
                bind_host=ctx.tunnel_bind_host,
                bind_port=ctx.tunnel_bind_port,
                connect_timeout=10,
                server_alive_interval=15,
                server_alive_count_max=3,
            )
            diagnosis = TunnelDiagnoser(
                ssh_config,
                tunnel_config,
                ProxyConfig(ctx.proxy_check_url, ctx.proxy_check_timeout),
            ).diagnose(
                ctx.vm_public_ip,
                vm_instance_id=ctx.vm_instance_id,
                previous_instance_id=ctx.vm_previous_instance_id,
                vm_identity_status=ctx.vm_identity_status,
            )
            repair_decision = decide_host_key_repair(
                ctx.vm_public_ip or "",
                vm_identity_classification=diagnosis.vm_identity_status,
                current_instance_id=diagnosis.vm_instance_id,
                previous_instance_id=diagnosis.vm_previous_instance_id,
                ssh_classification=diagnosis.ssh_classification,
            )
            info = diagnosis.info
            details = [f"Classification  {diagnosis.classification}"]
            if diagnosis.known_hosts != "not checked":
                details.append(f"known_hosts    {diagnosis.known_hosts}")
            if diagnosis.ssh_reachable is not None:
                details.append(f"SSH            {'reachable' if diagnosis.ssh_reachable else 'unreachable'}")
            if diagnosis.ssh_classification:
                details.append(f"SSH class      {diagnosis.ssh_classification}")
            if ctx.vm_name:
                details.append(f"VM             {ctx.vm_name}")
            if diagnosis.vm_instance_id:
                details.append(f"Instance ID    {diagnosis.vm_instance_id}")
            if diagnosis.vm_identity_status != "UNKNOWN":
                details.append(f"VM identity    {diagnosis.vm_identity_status}")
            if diagnosis.ssh_classification == "HOST_KEY_CHANGED":
                repair = (
                    "safe to refresh host identity"
                    if diagnosis.vm_identity_status in {"NEW", "REPLACED"}
                    else "automatic replacement refused"
                )
                details.append(f"Repair         {repair}")
            if diagnosis.ssh_stderr and ctx.verbose:
                details.append(f"SSH stderr     {diagnosis.ssh_stderr}")
            if diagnosis.proxy:
                details.append(f"Proxy          {'verified' if diagnosis.proxy.reachable else 'failed'}")
                if diagnosis.proxy.observed_ip:
                    details.append(f"Observed IP    {diagnosis.proxy.observed_ip}")
            if diagnosis.cause:
                details.append(f"Cause          {diagnosis.cause}")

            if info.running:
                if diagnosis.classification == "STALE_PYSPOTPROXY_TUNNEL":
                    return DoctorCheck(
                        name=self.name,
                        category=self.category,
                        status=DoctorCheckStatus.ERROR,
                        message="Stale persistent tunnel",
                        fixable=ctx.supervisor_running,
                        repair_decision=repair_decision,
                        details=tuple(details),
                    )
                if diagnosis.proxy and not diagnosis.proxy.reachable:
                    return DoctorCheck(
                        name=self.name,
                        category=self.category,
                        status=DoctorCheckStatus.ERROR,
                        message="Persistent tunnel SOCKS path failed",
                        fixable=ctx.supervisor_running,
                        repair_decision=repair_decision,
                        details=tuple(details),
                    )
                if info.owned_by_spotproxy or diagnosis.classification == "ADOPTABLE_MATCHING_TUNNEL":
                    msg = f"running (PID {info.pid})"
                    if info.target_host:
                        msg += f" -> {info.target_host}"
                    if info.target_ip:
                        msg += f" ({info.target_ip})"
                    return DoctorCheck(
                        name=self.name,
                        category=self.category,
                        status=DoctorCheckStatus.OK,
                        message=msg,
                        fixable=False,
                        repair_decision=repair_decision,
                        details=tuple(details),
                    )
                else:
                    return DoctorCheck(
                        name=self.name,
                        category=self.category,
                        status=DoctorCheckStatus.ERROR,
                        message=f"Port occupied by unknown process (PID {info.pid}), not managed by spotproxy",
                        fixable=False,
                        repair_decision=repair_decision,
                        details=tuple(details),
                    )
            status = (
                DoctorCheckStatus.ERROR
                if ctx.supervisor_running
                or ctx.routing_active
                or (ctx.vm_public_ip and diagnosis.ssh_reachable is False)
                else DoctorCheckStatus.INFO
            )
            upstream_cause = diagnosis.cause and diagnosis.cause != "no persistent tunnel process"
            message = (
                f"Persistent tunnel unavailable ({diagnosis.cause})"
                if upstream_cause
                else "Persistent tunnel unavailable (no persistent tunnel process)"
                if ctx.vm_public_ip and diagnosis.ssh_reachable
                else "Persistent tunnel unavailable (not running)"
                if status == DoctorCheckStatus.ERROR
                else "stopped (no supervisor or active routing)"
            )
            if ctx.routing_active:
                details.append("Routing        ERROR: active while tunnel is unavailable")
            return DoctorCheck(
                name=self.name,
                category=self.category,
                status=status,
                message=message,
                fixable=ctx.supervisor_running
                or (
                    diagnosis.ssh_classification == "HOST_KEY_CHANGED"
                    and diagnosis.vm_identity_status in {"NEW", "REPLACED"}
                ),
                details=tuple(details),
                repair_decision=repair_decision,
            )

        except ImportError:
            return DoctorCheck(
                name=self.name,
                category=self.category,
                status=DoctorCheckStatus.WARNING,
                message="Tunnel subsystem unavailable",
                fixable=False,
            )
        except Exception as e:
            return DoctorCheck(
                name=self.name,
                category=self.category,
                status=DoctorCheckStatus.ERROR,
                message=f"Check failed: {e}",
                fixable=False,
            )
