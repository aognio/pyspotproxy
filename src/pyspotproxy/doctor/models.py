"""Domain models for doctor diagnostics."""

from dataclasses import dataclass
from enum import Enum


class DoctorCheckStatus(Enum):
    """Status of an individual diagnostic check."""
    INFO = "info"
    OK = "ok"
    WARNING = "warning"
    ERROR = "error"


@dataclass(frozen=True)
class DoctorCheck:
    """Result of a single diagnostic check."""
    name: str
    category: str
    status: DoctorCheckStatus
    message: str
    fixable: bool = False
    details: tuple[str, ...] = ()
    repair_decision: object | None = None

    def is_healthy(self) -> bool:
        """Returns True if the check passed or is just a warning."""
        return self.status in (
            DoctorCheckStatus.INFO,
            DoctorCheckStatus.OK,
            DoctorCheckStatus.WARNING,
        )


@dataclass(frozen=True)
class DoctorReport:
    """Collection of all diagnostic checks."""
    checks: tuple[DoctorCheck, ...]
    executed_at: str | None = None

    @property
    def healthy(self) -> bool:
        """Returns True if all checks passed or only have warnings."""
        return all(check.is_healthy() for check in self.checks)

    @property
    def errors(self) -> tuple[DoctorCheck, ...]:
        """Returns all checks that failed with ERROR status."""
        return tuple(c for c in self.checks if c.status == DoctorCheckStatus.ERROR)

    @property
    def warnings(self) -> tuple[DoctorCheck, ...]:
        """Returns all checks that have WARNING status."""
        return tuple(c for c in self.checks if c.status == DoctorCheckStatus.WARNING)

    @property
    def infos(self) -> tuple[DoctorCheck, ...]:
        """Return informational, non-failure findings."""
        return tuple(c for c in self.checks if c.status == DoctorCheckStatus.INFO)

    @property
    def fixable_issues(self) -> tuple[DoctorCheck, ...]:
        """Returns all ERROR checks that are fixable."""
        return tuple(
            c for c in self.errors
            if c.fixable
        )

    @property
    def manual_issues(self) -> tuple[DoctorCheck, ...]:
        """Returns all ERROR checks that require manual intervention."""
        return tuple(
            c for c in self.errors
            if not c.fixable
        )

    @property
    def fixable_warnings(self) -> tuple[DoctorCheck, ...]:
        """Returns all WARNING checks that are fixable."""
        return tuple(
            c for c in self.warnings
            if c.fixable
        )

    @property
    def error_count(self) -> int:
        """Number of ERROR checks."""
        return len(self.errors)

    @property
    def warning_count(self) -> int:
        """Number of WARNING checks."""
        return len(self.warnings)

    @property
    def info_count(self) -> int:
        """Number of INFO checks."""
        return len(self.infos)


class PackageManager(Enum):
    """Supported package managers."""
    APT = "apt"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class PackageInstallResult:
    """Result of a package installation operation."""
    packages_attempted: tuple[str, ...]
    packages_installed: tuple[str, ...]
    packages_failed: tuple[str, ...]
    stdout: str
    stderr: str
    success: bool


class ListenerKind(Enum):
    """Classification of what owns a listener."""
    FREE = "free"
    PYSPOTPROXY = "pyspotproxy"
    SYSTEM_REDSOCKS = "system_redsocks"
    SSH_SOCKS_TUNNEL = "ssh_socks_tunnel"
    OTHER_PROCESS = "other_process"
    UNIDENTIFIED = "unidentified"


class RedsocksState(Enum):
    """Classification of redsocks port state (legacy alias)."""
    FREE = "free"
    PYSPOTPROXY_REDSOCKS = "pyspotproxy_redsocks"
    SYSTEM_REDSOCKS = "system_redsocks"
    OTHER_PROCESS = "other_process"
    UNKNOWN_PROCESS = "unknown_process"

    @classmethod
    def from_listener_kind(cls, kind: ListenerKind) -> "RedsocksState":
        """Convert ListenerKind to RedsocksState for backward compatibility."""
        mapping = {
            ListenerKind.FREE: cls.FREE,
            ListenerKind.PYSPOTPROXY: cls.PYSPOTPROXY_REDSOCKS,
            ListenerKind.SYSTEM_REDSOCKS: cls.SYSTEM_REDSOCKS,
            ListenerKind.OTHER_PROCESS: cls.OTHER_PROCESS,
            ListenerKind.SSH_SOCKS_TUNNEL: cls.OTHER_PROCESS,
            ListenerKind.UNIDENTIFIED: cls.UNKNOWN_PROCESS,
        }
        return mapping.get(kind, cls.UNKNOWN_PROCESS)


@dataclass(frozen=True)
class ListenerInfo:
    """Information about a TCP listener."""
    host: str
    port: int
    pid: int | None = None
    process_name: str | None = None
    username: str | None = None
    executable: str | None = None
    command: tuple[str, ...] | None = None
    config_path: str | None = None
    ppid: int | None = None
    remote_host: str | None = None
    remote_port: int | None = None


@dataclass(frozen=True)
class ListenerDiagnosis:
    """Complete diagnosis of a listener."""
    present: bool
    kind: ListenerKind
    listener: ListenerInfo | None
    systemd_service: "SystemdServiceInfo | None" = None
    permission_limited: bool = False


@dataclass(frozen=True)
class SystemdServiceInfo:
    """Information about a systemd service."""
    name: str
    is_installed: bool
    is_active: bool
    is_enabled: bool


@dataclass(frozen=True)
class RedsocksDiagnosis:
    """Diagnosis result for redsocks port."""
    state: RedsocksState
    listener: ListenerInfo | None
    systemd_service: SystemdServiceInfo | None
