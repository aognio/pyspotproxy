"""Main Doctor class for system diagnostics and repair."""

import platform
import logging
import subprocess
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


_logger = logging.getLogger(__name__)


class PrivilegeEscalator(Protocol):
    """Protocol for running commands with elevated privileges."""

    def run(self, cmd: list[str], check: bool = True) -> subprocess.CompletedProcess:
        """Run a command with privilege escalation."""
        ...


class SudoPrivilegeEscalator:
    """Runs commands using sudo -n (non-interactive)."""

    def run(self, cmd: list[str], check: bool = True) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["sudo", "-n"] + cmd,
            capture_output=True,
            text=True,
            check=check,
        )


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
        self._privileger = privileger or SudoPrivilegeEscalator()
        self._package_manager = package_manager
        self._systemd_checker = SystemdChecker(privileger)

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

    def _has_system_redsocks_conflict(self) -> bool:
        """Check if the system redsocks service is occupying the configured port."""
        from .listener import RedsocksDiagnoser

        diagnoser = RedsocksDiagnoser(
            bind_host=self._ctx.redsocks_bind_host,
            bind_port=self._ctx.redsocks_bind_port,
            pyspotproxy_config_path=self._ctx.redsocks_config_path,
            privileger=self._privileger,
        )
        diagnosis = diagnoser.diagnose()
        return diagnosis.state == RedsocksState.SYSTEM_REDSOCKS

    def _disable_system_redsocks_service(self) -> tuple[bool, str]:
        """Disable the system redsocks service. Returns (success, message)."""
        service_info = self._systemd_checker.check_service("redsocks")

        if not service_info.is_installed:
            return True, "redsocks.service not installed"

        if not service_info.is_active and not service_info.is_enabled:
            return True, "redsocks.service already stopped and disabled"

        result = self._systemd_checker.disable_service("redsocks")

        if result.returncode == 0:
            return True, "Stopped and disabled redsocks.service"
        else:
            return False, f"Failed to stop redsocks.service: {result.stderr}"

    def fix(self) -> tuple[DoctorReport, PackageInstallResult | None, tuple[str, ...]]:
        """Attempt to fix fixable issues.

        Returns (final_report, install_result, service_actions).
        """
        report = self.diagnose()
        fixable = report.fixable_issues
        service_messages: list[str] = []

        if not fixable:
            return report, None, ()

        if self._package_manager is None:
            self._package_manager = _get_package_manager()

        packages_to_install = self.get_missing_packages()
        install_result: PackageInstallResult | None = None

        if packages_to_install and self._package_manager:
            install_result = self._package_manager.install(list(packages_to_install))

            if install_result and install_result.success:
                final_report = self.diagnose()
                if self._has_system_redsocks_conflict():
                    success, msg = self._disable_system_redsocks_service()
                    service_messages.append(msg)
                    final_report = self.diagnose()
                return final_report, install_result, tuple(service_messages)

        final_report = self.diagnose()

        if self._has_system_redsocks_conflict():
            success, msg = self._disable_system_redsocks_service()
            service_messages.append(msg)
            final_report = self.diagnose()

        return final_report, install_result, tuple(service_messages)
