"""Runtime path management for SpotProxy.

Provides per-user runtime directories using XDG_RUNTIME_DIR with safe fallback.
"""

import json
import os
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import NamedTuple


class RuntimePaths(NamedTuple):
    """Paths for SpotProxy runtime files."""
    base_dir: Path
    tunnel_pid: Path
    tunnel_meta: Path
    supervisor_pid: Path
    supervisor_lock: Path
    supervisor_log: Path
    vm_identity: Path
    supervisor_state: Path
    control_socket: Path


class RuntimeError(Exception):
    """Raised when runtime directory cannot be created or accessed."""
    pass


class TunnelMetadata(NamedTuple):
    """Runtime metadata for persistent tunnel."""
    pid: int
    target_host: str
    target_ip: str
    bind_host: str
    bind_port: int
    created_at: str
    ssh_user: str = ""
    ssh_port: int = 22
    vm_identity: str | None = None


def get_runtime_dir(env: dict[str, str] | None = None) -> Path:
    """Get the SpotProxy runtime directory.

    Prefers XDG_RUNTIME_DIR if available and usable, otherwise falls back to
    a per-user directory in /tmp.

    Args:
        env: Optional environment dict for testing. If None, uses os.environ.

    Returns:
        The Path to the SpotProxy runtime directory.

    Raises:
        RuntimeError: If the runtime directory cannot be created.
    """
    if env is None:
        env = os.environ

    xdg_runtime = env.get("XDG_RUNTIME_DIR", "")

    if xdg_runtime and Path(xdg_runtime).is_dir():
        runtime_base = Path(xdg_runtime)
    else:
        runtime_base = _get_fallback_runtime_dir(env)

    runtime_dir = runtime_base / "pyspotproxy"

    _ensure_runtime_dir(runtime_dir)

    return runtime_dir


def _get_fallback_runtime_dir(env: dict[str, str] | None = None) -> Path:
    """Get the fallback runtime directory in /tmp.

    Uses a per-user subdirectory to avoid collisions between users.

    Args:
        env: Optional environment dict for testing.

    Returns:
        The fallback base runtime directory path.
    """
    if env is None:
        env = os.environ

    uid = os.getuid()
    return Path(f"/tmp/pyspotproxy-{uid}")


def _ensure_runtime_dir(path: Path) -> None:
    """Ensure the runtime directory exists with appropriate permissions.

    Args:
        path: The directory path to create.

    Raises:
        RuntimeError: If the directory cannot be created or has wrong ownership.
    """
    if path.exists():
        if not path.is_dir():
            raise RuntimeError(
                f"Runtime path exists but is not a directory: {path}"
            )

        if not _is_safe_runtime_dir(path):
            raise RuntimeError(
                f"Runtime directory has incorrect ownership: {path}"
            )
        return

    try:
        path.mkdir(mode=0o700, parents=True)
    except PermissionError as e:
        raise RuntimeError(
            f"Cannot create runtime directory: {path}\n"
            f"  Error: {e}"
        ) from e
    except OSError as e:
        raise RuntimeError(
            f"Cannot create runtime directory: {path}\n"
            f"  Error: {e}"
        ) from e


def _is_safe_runtime_dir(path: Path) -> bool:
    """Check if a runtime directory has correct ownership.

    The directory must be owned by the current user and not be world-writable
    or group-writable.

    Args:
        path: The directory to check.

    Returns:
        True if the directory is safe, False otherwise.
    """
    try:
        stat = path.stat()
        uid = os.getuid()

        if stat.st_uid != uid:
            return False

        mode = stat.st_mode
        if mode & 0o077:
            return False

        return True
    except OSError:
        return False


def get_runtime_paths(env: dict[str, str] | None = None) -> RuntimePaths:
    """Get all SpotProxy runtime paths.

    Args:
        env: Optional environment dict for testing.

    Returns:
        RuntimePaths with all relevant runtime file paths.
    """
    runtime_dir = get_runtime_dir(env)

    return RuntimePaths(
        base_dir=runtime_dir,
        tunnel_pid=runtime_dir / "tunnel.pid",
        tunnel_meta=runtime_dir / "tunnel.json",
        supervisor_pid=runtime_dir / "supervisor.pid",
        supervisor_lock=runtime_dir / "supervisor.lock",
        supervisor_log=runtime_dir / "pyspotproxy.log",
        vm_identity=runtime_dir / "vm-identity.json",
        supervisor_state=runtime_dir / "supervisor-state.json",
        control_socket=runtime_dir / "control.sock",
    )


def write_supervisor_state(**values: object) -> None:
    """Write a small heartbeat/state record for startup diagnostics."""
    path = get_runtime_paths().supervisor_state
    temporary = path.with_suffix(".tmp")
    with temporary.open("w") as handle:
        json.dump(values, handle)
    temporary.replace(path)


def read_supervisor_state() -> dict[str, object] | None:
    """Read the supervisor heartbeat without trusting it as proof of liveness."""
    try:
        with get_runtime_paths().supervisor_state.open() as handle:
            value = json.load(handle)
        return value if isinstance(value, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def load_vm_identity() -> dict[str, str] | None:
    """Load the last known provider identity for the configured VM."""
    path = get_runtime_paths().vm_identity
    try:
        with path.open() as handle:
            value = json.load(handle)
        if not isinstance(value, dict) or not value.get("instance_id"):
            return None
        return {str(key): str(item) for key, item in value.items()}
    except (OSError, json.JSONDecodeError):
        return None


def save_vm_identity(instance_id: str, public_ip: str | None) -> None:
    """Persist provider identity used to detect VM replacement."""
    path = get_runtime_paths().vm_identity
    with path.open("w") as handle:
        json.dump({"instance_id": instance_id, "public_ip": public_ip or ""}, handle)


def is_pyspotproxy_owned_config_path(config_path: str | None) -> bool:
    """Check if a config path is owned by pyspotproxy.

    This checks for both the XDG runtime path and any other pyspotproxy-owned
    runtime locations.

    Args:
        config_path: The config path to check.

    Returns:
        True if the path is owned by pyspotproxy.
    """
    if config_path is None:
        return False

    runtime_dir = get_runtime_dir()

    if config_path.startswith(str(runtime_dir)):
        return True

    if "/run/pyspotproxy" in config_path:
        return True

    return False


def save_tunnel_metadata(metadata: TunnelMetadata) -> None:
    """Save tunnel metadata to runtime directory.

    Args:
        metadata: The tunnel metadata to save.
    """
    paths = get_runtime_paths()
    with open(paths.tunnel_meta, "w") as f:
        json.dump({
            "pid": metadata.pid,
            "target_host": metadata.target_host,
            "target_ip": metadata.target_ip,
            "bind_host": metadata.bind_host,
            "bind_port": metadata.bind_port,
            "created_at": metadata.created_at,
            "ssh_user": metadata.ssh_user,
            "ssh_port": metadata.ssh_port,
            "vm_identity": metadata.vm_identity,
        }, f, indent=2)


def load_tunnel_metadata() -> TunnelMetadata | None:
    """Load tunnel metadata from runtime directory.

    Returns:
        TunnelMetadata if exists, None otherwise.
    """
    paths = get_runtime_paths()
    if not paths.tunnel_meta.exists():
        return None

    try:
        with open(paths.tunnel_meta) as f:
            data = json.load(f)
        return TunnelMetadata(
            pid=data["pid"],
            target_host=data["target_host"],
            target_ip=data["target_ip"],
            bind_host=data["bind_host"],
            bind_port=data["bind_port"],
            created_at=data["created_at"],
            ssh_user=data.get("ssh_user", ""),
            ssh_port=data.get("ssh_port", 22),
            vm_identity=data.get("vm_identity"),
        )
    except (json.JSONDecodeError, KeyError):
        return None


def clear_tunnel_metadata() -> None:
    """Clear tunnel metadata from runtime directory."""
    paths = get_runtime_paths()
    try:
        paths.tunnel_meta.unlink(missing_ok=True)
    except OSError:
        pass


class OperationalState(Enum):
    """Overall SpotProxy operational state."""
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    STOPPED = "stopped"


class ComponentState(Enum):
    """State of an individual component."""
    HEALTHY = "healthy"
    FAILED = "failed"
    MISSING = "missing"
    DEGRADED = "degraded"


@dataclass(frozen=True)
class VmState:
    """State of the Spot VM component."""
    exists: bool = False
    running: bool = False
    public_ip: str | None = None
    preempted: bool = False
    state: ComponentState = ComponentState.MISSING


@dataclass(frozen=True)
class TunnelComponentState:
    """State of the SOCKS tunnel component."""
    running: bool = False
    owned_by_spotproxy: bool = False
    pid: int | None = None
    target_ip: str | None = None
    healthy: bool = False
    state: ComponentState = ComponentState.MISSING


@dataclass(frozen=True)
class RedsocksComponentState:
    """State of the redsocks component."""
    running: bool = False
    listening: bool = False
    state: ComponentState = ComponentState.MISSING


@dataclass(frozen=True)
class RoutingComponentState:
    """State of the routing (nftables) component."""
    active: bool = False
    users_configured: int = 0
    users_runtime: int = 0
    state: ComponentState = ComponentState.MISSING


@dataclass(frozen=True)
class SystemState:
    """Complete system state snapshot."""
    operational: OperationalState
    supervisor_pid: int | None = None
    supervisor_running: bool = False
    vm: VmState = field(default_factory=VmState)
    tunnel: TunnelComponentState = field(default_factory=TunnelComponentState)
    redsocks: RedsocksComponentState = field(default_factory=RedsocksComponentState)
    routing: RoutingComponentState = field(default_factory=RoutingComponentState)
    routing_enabled: bool = False
