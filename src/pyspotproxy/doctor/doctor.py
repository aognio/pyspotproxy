"""Main Doctor class for system diagnostics and repair."""

import platform
import logging
import subprocess
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Protocol

from .checks import Check, CheckContext, get_all_checks
from .listener import SystemdChecker
from .models import (
    DoctorCheck,
    DoctorCheckStatus,
    DoctorReport,
    PackageInstallResult,
    PackageManager,
    RedsocksState,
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
        return self._runner.run(cmd, capture_output=True, text=True, check=check)


class PackageManagerAdapter(Protocol):
    """Protocol for package managers."""

    def detect() -> PackageManager:
        """Detect the available package manager."""
        ...

    def install(self, packages: list[str]) -> PackageInstallResult:
        """Install packages."""
        ...


class AptPackageManager:
    """Debian/Ubuntu apt-get package manager."""

    @staticmethod
    def detect() -> PackageManager:
        """Detect if apt-get is available."""
        if platform.system() != "Linux":
            return PackageManager.UNKNOWN

        try:
            subprocess.run(
                ["apt-get", "--version"],
                capture_output=True,
                timeout=5,
                check=True,
            )
            return PackageManager.APT
        except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
            return PackageManager.UNKNOWN

    def __init__(self, privileger: PrivilegeEscalator | None = None) -> None:
        self._privileger = privileger or SudoPrivilegeEscalator()

    def install(self, packages: list[str]) -> PackageInstallResult:
        """Install packages using apt-get."""
        if not packages:
            return PackageInstallResult(
                packages_attempted=(),
                packages_installed=(),
                packages_failed=(),
                stdout="",
                stderr="",
                success=True,
            )

        try:
            update_result = self._privileger.run(
                ["apt-get", "update"],
                check=False,
            )
            if update_result.returncode != 0:
                return PackageInstallResult(
                    packages_attempted=tuple(packages),
                    packages_installed=(),
                    packages_failed=tuple(packages),
                    stdout=update_result.stdout,
                    stderr=update_result.stderr,
                    success=False,
                )

            install_result = self._privileger.run(
                ["apt-get", "install", "-y"] + packages,
                check=False,
            )

            if install_result.returncode == 0:
                return PackageInstallResult(
                    packages_attempted=tuple(packages),
                    packages_installed=tuple(packages),
                    packages_failed=(),
                    stdout=install_result.stdout,
                    stderr=install_result.stderr,
                    success=True,
                )
            else:
                return PackageInstallResult(
                    packages_attempted=tuple(packages),
                    packages_installed=(),
                    packages_failed=tuple(packages),
                    stdout=install_result.stdout,
                    stderr=install_result.stderr,
                    success=False,
                )

        except Exception as e:
            return PackageInstallResult(
                packages_attempted=tuple(packages),
                packages_installed=(),
                packages_failed=tuple(packages),
                stdout="",
                stderr=str(e),
                success=False,
            )


def _get_package_manager() -> PackageManagerAdapter | None:
    """Detect and return the appropriate package manager."""
    detected = AptPackageManager.detect()

    if detected == PackageManager.APT:
        return AptPackageManager()

    return None


class Doctor:
    """System diagnostics and repair for SpotProxy prerequisites."""

    def __init__(
        self,
        ctx: CheckContext,
        privileger: PrivilegeEscalator | None = None,
        package_manager: PackageManagerAdapter | None = None,
    ) -> None:
        self._ctx = ctx
        self._privileger = privileger or SudoPrivilegeEscalator(allow_sudo=ctx.allow_sudo)
        self._package_manager = package_manager
        self._systemd_checker = SystemdChecker(self._privileger)

    def diagnose(self) -> DoctorReport:
        """Run all diagnostic checks (read-only)."""
        checks = get_all_checks(self._ctx)
        results: list[DoctorCheck] = []

        for check in checks:
            _logger.debug("Running doctor check: %s", check.name)
            try:
                result = check.run(self._ctx)
                results.append(result)
                _logger.debug(
                    "Doctor check result name=%s status=%s message=%s",
                    result.name,
                    result.status.value,
                    result.message,
                )
            except Exception as e:
                _logger.debug("Doctor check raised name=%s error=%s", check.name, e)
                results.append(DoctorCheck(
                    name=check.name,
                    category=check.category,
                    status=DoctorCheckStatus.ERROR,
                    message=f"Check failed: {e}",
                    fixable=False,
                ))

        return DoctorReport(
            checks=tuple(results),
            executed_at=datetime.now().isoformat(),
        )

    def get_missing_packages(self) -> tuple[str, ...]:
        """Get list of missing packages that can be installed."""
        import shutil

        missing: list[str] = []
        packages_map = {
            "redsocks": "redsocks",
            "nft": "nftables",
            "ssh": "openssh-client",
        }

        for executable, package in packages_map.items():
            if shutil.which(executable) is None:
                missing.append(package)

        return tuple(missing)

    def _redsocks_manager(self):
        from ..config import RedsocksConfig, TunnelConfig
        from ..routing.redsocks import RedsocksManager

        return RedsocksManager(
            RedsocksConfig(self._ctx.redsocks_bind_host, self._ctx.redsocks_bind_port),
            TunnelConfig(self._ctx.tunnel_bind_host, self._ctx.tunnel_bind_port),
            config_path=self._ctx.redsocks_config_path,
            allow_sudo=self._ctx.allow_sudo,
        )

    def _repair_redsocks_config(self) -> tuple[bool, str]:
        manager = self._redsocks_manager()
        status = manager.inspect_configuration()
        if status.matches:
            return True, "Redsocks configuration already matches"
        try:
            original = status.path.read_text()
        except OSError as exc:
            return False, f"Cannot read {status.path}: {exc}"
        repaired = manager.repair_configuration_text(original)
        if repaired is None:
            return False, f"Cannot safely update relevant redsocks block in {status.path}"
        temporary_path: str | None = None
        try:
            with tempfile.NamedTemporaryFile(mode="w", delete=False) as temporary:
                temporary.write(repaired)
                temporary_path = temporary.name
            result = self._privileger.run(
                ["install", "-m", "644", temporary_path, str(status.path)],
                check=False,
            )
            if result.returncode != 0:
                return False, f"Could not update {status.path}: {result.stderr.strip()}"
            return True, f"Updated {status.path}"
        finally:
            if temporary_path:
                Path(temporary_path).unlink(missing_ok=True)

    def _ensure_redsocks_service(self, restart: bool = False) -> tuple[bool, tuple[str, ...]]:
        manager = self._redsocks_manager()
        status = manager.service_status()
        if not status.installed:
            return False, ("redsocks.service is not installed",)
        actions: list[str] = []
        if not status.enabled:
            result = self._privileger.run(["systemctl", "enable", "redsocks"], check=False)
            if result.returncode != 0:
                return False, (f"Could not enable redsocks.service: {result.stderr.strip()}",)
            actions.append("Enabled redsocks.service")
        if restart or (status.active and not manager.is_listening()):
            result = self._privileger.run(["systemctl", "restart", "redsocks"], check=False)
            if result.returncode != 0:
                return False, (f"Could not restart redsocks.service: {result.stderr.strip()}",)
            actions.append("Restarted redsocks.service")
            status = manager.service_status()
        if not status.active:
            result = self._privileger.run(["systemctl", "start", "redsocks"], check=False)
            if result.returncode != 0:
                return False, (f"Could not start redsocks.service: {result.stderr.strip()}",)
            actions.append("Started redsocks.service")
        return True, tuple(actions)

    def fix(self) -> tuple[DoctorReport, PackageInstallResult | None, tuple[str, ...]]:
        """Attempt to fix fixable issues.

        Returns (final_report, install_result, service_actions).
        """
        report = self.diagnose()
        fixable = report.fixable_issues + report.fixable_warnings
        service_messages: list[str] = []

        if not fixable:
            return report, None, ()

        if self._package_manager is None:
            detected = AptPackageManager.detect()
            self._package_manager = (
                AptPackageManager(SudoPrivilegeEscalator(self._ctx.allow_sudo))
                if detected == PackageManager.APT else None
            )

        packages_to_install = self.get_missing_packages()
        install_result: PackageInstallResult | None = None

        if packages_to_install and self._package_manager:
            install_result = self._package_manager.install(list(packages_to_install))
            if not install_result.success:
                return report, install_result, tuple(service_messages)

        final_report = self.diagnose()
        config_changed = False
        transparent_path_failed = any(
            check.name == "Leak protection"
            and check.fixable
            and check.message.startswith("TRANSPARENT_PATH_FAILED")
            for check in final_report.checks
        )
        config_checks = [check for check in final_report.checks if check.name == "Redsocks"]
        if any(check.status == DoctorCheckStatus.ERROR and "configuration" in check.message.lower() for check in config_checks):
            success, message = self._repair_redsocks_config()
            service_messages.append(message)
            if not success:
                return final_report, install_result, tuple(service_messages)
            config_changed = True
            final_report = self.diagnose()

        success, actions = self._ensure_redsocks_service(
            restart=config_changed or transparent_path_failed
        )
        service_messages.extend(actions)
        if not success:
            return final_report, install_result, tuple(service_messages)
        final_report = self.diagnose()

        return final_report, install_result, tuple(service_messages)
