"""Listener and process inspection for doctor diagnostics."""

import os
import logging
import subprocess
from pathlib import Path
from typing import Protocol

from .models import (
    ListenerDiagnosis,
    ListenerInfo,
    ListenerKind,
    RedsocksDiagnosis,
    RedsocksState,
    SystemdServiceInfo,
)
from ..runtime_options import PrivilegedRunner


_logger = logging.getLogger(__name__)


class PrivilegeEscalator(Protocol):
    """Protocol for running commands with elevated privileges."""

    def run(self, cmd: list[str], check: bool = True) -> subprocess.CompletedProcess:
        """Run a command with privilege escalation."""
        ...


class SudoPrivilegeEscalator:
    """Runs commands using sudo -n (non-interactive)."""

    def __init__(self, allow_sudo: bool = True) -> None:
        self._runner = PrivilegedRunner(allow_sudo=allow_sudo)

    def run(self, cmd: list[str], check: bool = True) -> subprocess.CompletedProcess:
        _logger.debug("Executing privileged command: %s", cmd)
        return self._runner.run(cmd, capture_output=True, text=True, check=check)


class ListenerInspector:
    """Inspects TCP listeners and their owning processes.

    This class provides privilege-aware inspection:
    1. First attempts unprivileged inspection
    2. If port is occupied but PID is unknown, attempts privileged inspection
    3. Distinguishes between "unknown due to permissions" vs "genuinely unknown"
    """

    def __init__(self, privileger: PrivilegeEscalator | None = None) -> None:
        self._privileger = privileger

    def inspect(self, host: str, port: int) -> ListenerDiagnosis:
        """Inspect what's listening on host:port with privilege awareness.

        Returns a complete diagnosis including:
        - Whether a listener is present
        - What kind of listener it is (if identifiable)
        - Full process information (if available)
        - Whether we're permission-limited
        """
        result = self._try_inspect(host, port, privileged=False)

        if result is not None and result.present and result.listener is not None:
            listener = result.listener
            if listener.pid is None and self._privileger is not None:
                privileged_result = self._try_inspect(host, port, privileged=True)
                if privileged_result and privileged_result.listener:
                    result = ListenerDiagnosis(
                        present=True,
                        kind=privileged_result.kind,
                        listener=privileged_result.listener,
                        systemd_service=privileged_result.systemd_service,
                        permission_limited=False,
                    )

        if result is None:
            return ListenerDiagnosis(
                present=False,
                kind=ListenerKind.FREE,
                listener=None,
                systemd_service=None,
                permission_limited=False,
            )

        return result

    def _try_inspect(
        self,
        host: str,
        port: int,
        privileged: bool = False,
    ) -> ListenerDiagnosis | None:
        """Attempt to inspect using ss command."""
        try:
            cmd = ["ss", "-tlnp", f"sport = :{port}"]
            _logger.debug("Inspecting listener with: %s", cmd)
            if privileged and self._privileger:
                result = self._privileger.run(cmd, check=False)
            else:
                result = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=5,
                )

            if result.returncode != 0:
                _logger.debug("Listener inspection exit code=%s stderr=%s", result.returncode, result.stderr)
                return None

            listener = self._parse_ss_output(result.stdout, host, port)

            if listener is None:
                return ListenerDiagnosis(
                    present=False,
                    kind=ListenerKind.FREE,
                    listener=None,
                    systemd_service=None,
                    permission_limited=privileged,
                )

            kind = self._classify_listener(listener)
            return ListenerDiagnosis(
                present=True,
                kind=kind,
                listener=listener,
                systemd_service=None,
                permission_limited=False,
            )

        except Exception:
            return None

    def _parse_ss_output(self, output: str, host: str, port: int) -> ListenerInfo | None:
        """Parse ss output to find the listener on the given host:port."""
        for line in output.split("\n"):
            if f":{port}" not in line:
                continue
            if host not in line:
                continue

            pid, process_name, username = self._extract_process_info(line)
            executable = None
            command = None
            config_path = None
            ppid = None

            if pid:
                command = self._get_command(pid)
                executable = self._get_executable(pid)
                ppid = self._get_ppid(pid)
                config_path = self._detect_config_path(command)

            return ListenerInfo(
                host=host,
                port=port,
                pid=pid,
                process_name=process_name,
                username=username,
                executable=executable,
                command=command,
                config_path=config_path,
                ppid=ppid,
            )

        return None

    def _extract_process_info(self, line: str) -> tuple[int | None, str | None, str | None]:
        """Extract PID, process name, and username from ss output."""
        pid = None
        process_name = None
        username = None

        if "pid=" in line:
            try:
                pid_part = line.split("pid=")[1].split(",")[0]
                pid = int(pid_part)
            except (IndexError, ValueError):
                pass

        if "users:" in line:
            users_part = line.split("users:")[1].split(")")[0]
            parts = users_part.split("(")
            if len(parts) >= 2:
                username = parts[0].strip()
                process_name = parts[1].replace("pid=", "").split(",")[0].strip()
                if not process_name:
                    process_name = None
                if not username:
                    username = None

        return pid, process_name, username

    def _get_command(self, pid: int) -> tuple[str, ...] | None:
        """Get the full command line for a process."""
        try:
            cmdline_path = Path(f"/proc/{pid}/cmdline")
            if cmdline_path.exists():
                content = cmdline_path.read_text()
                parts = content.split("\x00")
                return tuple(p for p in parts if p)
        except Exception:
            pass
        return None

    def _get_executable(self, pid: int) -> str | None:
        """Get the executable path for a process."""
        try:
            exe_path = Path(f"/proc/{pid}/exe")
            if exe_path.exists():
                target = os.readlink(exe_path)
                if target.endswith(" (deleted)"):
                    target = target[:-10]
                return target
        except Exception:
            pass
        return None

    def _get_ppid(self, pid: int) -> int | None:
        """Get the parent PID of a process."""
        try:
            status_path = Path(f"/proc/{pid}/status")
            if status_path.exists():
                content = status_path.read_text()
                for line in content.split("\n"):
                    if line.startswith("PPid:"):
                        return int(line.split()[1])
        except Exception:
            pass
        return None

    def _detect_config_path(self, command: tuple[str, ...] | None) -> str | None:
        """Detect the configuration file path from a command."""
        if command is None:
            return None
        cmdline = " ".join(command)
        if "-c " in cmdline:
            parts = cmdline.split("-c ")
            if len(parts) > 1:
                config = parts[1].split()[0]
                return config
        return None

    def _classify_listener(self, listener: ListenerInfo) -> ListenerKind:
        """Classify what type of listener this is."""
        if listener.process_name in ("ssh", "") or listener.process_name is None:
            if self._is_ssh_socks_tunnel(listener):
                return ListenerKind.SSH_SOCKS_TUNNEL

        if listener.process_name in ("redsocks", "") or listener.process_name is None:
            if self._is_pyspotproxy_owned(listener):
                return ListenerKind.PYSPOTPROXY
            if self._is_system_redsocks(listener):
                return ListenerKind.SYSTEM_REDSOCKS
            if listener.process_name is None or listener.process_name == "":
                return ListenerKind.UNIDENTIFIED

        if listener.process_name is not None and listener.process_name != "":
            return ListenerKind.OTHER_PROCESS

        return ListenerKind.UNIDENTIFIED

    def _is_ssh_socks_tunnel(self, listener: ListenerInfo) -> bool:
        """Check if this is an SSH dynamic forward tunnel."""
        if listener.command:
            cmdline = " ".join(listener.command)
            if "-D" in cmdline or "-o " in cmdline:
                return True
        return False

    def _is_pyspotproxy_owned(self, listener: ListenerInfo) -> bool:
        """Check if this redsocks is owned by pyspotproxy."""
        from ..runtime import is_pyspotproxy_owned_config_path

        if is_pyspotproxy_owned_config_path(listener.config_path):
            return True
        if listener.command and any("/run/pyspotproxy" in arg for arg in listener.command):
            return True
        return False

    def _is_system_redsocks(self, listener: ListenerInfo) -> bool:
        """Check if this is the system/distro redsocks service.

        Conservative detection based on:
        - Config path in /etc/redsocks.conf
        - Running as 'redsocks' user
        - PPID is 1 (systemd-managed)
        - Executable is /usr/sbin/redsocks
        """
        if listener.config_path and "/etc/redsocks.conf" in listener.config_path:
            return True

        if listener.username == "redsocks":
            return True

        if listener.ppid == 1:
            return True

        if listener.executable == "/usr/sbin/redsocks":
            return True

        return False


class SOCKSTunnelDiagnoser:
    """Diagnoses the SOCKS tunnel endpoint."""

    def __init__(
        self,
        bind_host: str,
        bind_port: int,
        privileger: PrivilegeEscalator | None = None,
    ) -> None:
        self._bind_host = bind_host
        self._bind_port = bind_port
        self._inspector = ListenerInspector(privileger)

    def diagnose(self) -> ListenerDiagnosis:
        """Diagnose the SOCKS tunnel endpoint."""
        return self._inspector.inspect(self._bind_host, self._bind_port)


class RedsocksDiagnoser:
    """Diagnoses the state of the redsocks port."""

    def __init__(
        self,
        bind_host: str,
        bind_port: int,
        pyspotproxy_config_path: str = "/run/pyspotproxy/redsocks.conf",
        privileger: PrivilegeEscalator | None = None,
    ) -> None:
        self._bind_host = bind_host
        self._bind_port = bind_port
        self._pyspotproxy_config_path = pyspotproxy_config_path
        self._inspector = ListenerInspector(privileger)
        self._systemd_checker = SystemdChecker(privileger)

    def diagnose(self) -> RedsocksDiagnosis:
        """Diagnose the current state of the redsocks port."""
        diagnosis = self._inspector.inspect(self._bind_host, self._bind_port)
        systemd_info = self._systemd_checker.check_service("redsocks")

        if not diagnosis.present:
            return RedsocksDiagnosis(
                state=RedsocksState.FREE,
                listener=None,
                systemd_service=systemd_info,
            )

        state = RedsocksState.from_listener_kind(diagnosis.kind)

        listener = diagnosis.listener
        if listener and systemd_info:
            listener = ListenerInfo(
                host=listener.host,
                port=listener.port,
                pid=listener.pid,
                process_name=listener.process_name,
                username=listener.username,
                executable=listener.executable,
                command=listener.command,
                config_path=listener.config_path,
                ppid=listener.ppid,
                remote_host=listener.remote_host,
                remote_port=listener.remote_port,
            )

        return RedsocksDiagnosis(
            state=state,
            listener=listener,
            systemd_service=systemd_info,
        )

    def diagnose_full(self) -> ListenerDiagnosis:
        """Diagnose with full information including permission status."""
        return self._inspector.inspect(self._bind_host, self._bind_port)


class SystemdChecker:
    """Checks systemd service status."""

    def __init__(self, privileger: PrivilegeEscalator | None = None) -> None:
        self._privileger = privileger

    def check_service(self, service_name: str) -> SystemdServiceInfo:
        """Check if a systemd service is installed, active, and enabled."""
        is_installed = self._is_service_installed(service_name)
        is_active = self._is_service_active(service_name) if is_installed else False
        is_enabled = self._is_service_enabled(service_name) if is_installed else False

        return SystemdServiceInfo(
            name=service_name,
            is_installed=is_installed,
            is_active=is_active,
            is_enabled=is_enabled,
        )

    def _is_service_installed(self, service_name: str) -> bool:
        """Check if a service is installed."""
        try:
            result = subprocess.run(
                ["systemctl", "cat", f"{service_name}.service"],
                capture_output=True,
                timeout=5,
            )
            return result.returncode == 0
        except Exception:
            return False

    def _is_service_active(self, service_name: str) -> bool:
        """Check if a service is active."""
        try:
            result = subprocess.run(
                ["systemctl", "is-active", service_name],
                capture_output=True,
                text=True,
                timeout=5,
            )
            return result.returncode == 0 and result.stdout.strip() == "active"
        except Exception:
            return False

    def _is_service_enabled(self, service_name: str) -> bool:
        """Check if a service is enabled."""
        try:
            result = subprocess.run(
                ["systemctl", "is-enabled", service_name],
                capture_output=True,
                text=True,
                timeout=5,
            )
            return result.returncode == 0 and result.stdout.strip() == "enabled"
        except Exception:
            return False

    def disable_service(self, service_name: str) -> subprocess.CompletedProcess:
        """Disable and stop a systemd service."""
        command_runner = self._privileger.run if self._privileger else subprocess.run
        stop_result = command_runner(["systemctl", "stop", service_name], check=False)
        if stop_result.returncode != 0:
            return stop_result
        disable_result = command_runner(
            ["systemctl", "disable", service_name],
            check=False,
        )
        if stop_result.stderr:
            disable_result.stderr = f"{stop_result.stderr}\n{disable_result.stderr}".strip()
        return disable_result
