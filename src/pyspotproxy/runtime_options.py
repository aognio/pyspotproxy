"""Explicit process capabilities selected by the CLI."""

import logging
import shutil
import subprocess
from dataclasses import dataclass

_logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class RuntimeOptions:
    verbose: bool = False
    allow_sudo: bool = False


class PrivilegeUnavailable(RuntimeError):
    """Raised when an operation needs sudo but it was not authorized."""


class PrivilegedRunner:
    """Run narrowly scoped commands with explicit non-interactive sudo."""

    def __init__(self, allow_sudo: bool = False) -> None:
        self.allow_sudo = allow_sudo

    def preflight(self) -> subprocess.CompletedProcess[str]:
        if not self.allow_sudo:
            raise PrivilegeUnavailable("sudo capability was not enabled; rerun with --sudo")
        if shutil.which("sudo") is None:
            raise PrivilegeUnavailable("sudo executable is not installed")
        _logger.debug("Executing: sudo -n true")
        result = subprocess.run(
            ["sudo", "-n", "true"], capture_output=True, text=True, check=False, timeout=5
        )
        if result.returncode != 0:
            raise PrivilegeUnavailable(
                result.stderr.strip() or "non-interactive sudo authorization was denied"
            )
        return result

    def command(self, command: list[str], *, user: str | int | None = None) -> list[str]:
        if not self.allow_sudo:
            raise PrivilegeUnavailable("sudo capability was not enabled; rerun with --sudo")
        result = ["sudo", "-n"]
        if user is not None:
            result.extend(["-u", str(user)])
        result.extend(command)
        return result

    def run(
        self,
        command: list[str],
        *,
        user: str | int | None = None,
        check: bool = False,
        **kwargs,
    ) -> subprocess.CompletedProcess:
        argv = self.command(command, user=user)
        _logger.debug("Executing privileged command: %s", argv)
        return subprocess.run(argv, check=check, **kwargs)
