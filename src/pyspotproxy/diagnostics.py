"""Logging and safe diagnostic formatting for SpotProxy."""

from __future__ import annotations

import logging
import os
import platform
import re
import shlex
import subprocess
import socket
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterable, Iterator

from .runtime import get_runtime_paths, read_supervisor_state


_LOGGER_PREFIX = "pyspotproxy"
_MAX_OUTPUT_LENGTH = 4000
_SECRET_NAMES = (
    "password",
    "passwd",
    "secret",
    "token",
    "authorization",
    "credential",
    "api_token",
    "api-key",
    "api_key",
    "client_secret",
)


def redact_text(value: str) -> str:
    """Redact common credential-bearing values from diagnostic text."""
    redacted = value
    lowered = redacted.lower()
    for marker in (
        "token=",
        "password=",
        "passwd=",
        "secret=",
        "authorization=",
        "api_key=",
        "api-key=",
        "client_secret=",
    ):
        start = lowered.find(marker)
        while start >= 0:
            value_start = start + len(marker)
            value_end = value_start
            while value_end < len(redacted) and not redacted[value_end].isspace():
                value_end += 1
            redacted = redacted[:value_start] + "<redacted>" + redacted[value_end:]
            lowered = redacted.lower()
            start = lowered.find(marker, value_start + len("<redacted>"))
    redacted = re.sub(
        r"(?i)authorization\s*:\s*(?:bearer\s+)?[^\s]+|bearer\s+[^\s]+",
        "Authorization: <redacted>",
        redacted,
    )
    return redacted


def redact_command(command: Iterable[str]) -> list[str]:
    """Return a command with values for credential-like options redacted."""
    result: list[str] = []
    redact_next = False
    for argument in command:
        if redact_next:
            result.append("<redacted>")
            redact_next = False
            continue
        lowered = argument.lower()
        if any(name in lowered for name in _SECRET_NAMES) and "=" not in argument:
            result.append(argument)
            redact_next = True
        elif any(name in lowered for name in _SECRET_NAMES) and "=" in argument:
            result.append(argument.split("=", 1)[0] + "=<redacted>")
        else:
            result.append(argument)
    return result


def format_command(command: Iterable[str]) -> str:
    """Format a command safely for a debug log."""
    return shlex.join(redact_command(command))


def truncate_output(value: str | None) -> str:
    """Keep subprocess diagnostics useful without flooding logs."""
    if not value:
        return ""
    value = redact_text(value.strip())
    if len(value) <= _MAX_OUTPUT_LENGTH:
        return value
    return value[:_MAX_OUTPUT_LENGTH] + "…<truncated>"


def log_subprocess_result(
    logger: logging.Logger,
    command: Iterable[str],
    returncode: int,
    stdout: str | None = None,
    stderr: str | None = None,
    elapsed: float | None = None,
) -> None:
    """Log safe command results at debug level."""
    logger.debug("Executing: %s", format_command(command))
    logger.debug("Process exit code: %s", returncode)
    if elapsed is not None:
        logger.debug("Process elapsed: %.3fs", elapsed)
    if stdout:
        logger.debug("stdout: %s", truncate_output(stdout))
    if stderr:
        logger.debug("stderr: %s", truncate_output(stderr))


@contextmanager
def timed(logger: logging.Logger, operation: str, **fields: object) -> Iterator[None]:
    """Log an operation's observed start, result, timing, and failures."""
    details = " ".join(f"{key}={redact_text(str(value))}" for key, value in fields.items())
    suffix = f" {details}" if details else ""
    started = time.monotonic()
    logger.debug("OBSERVED operation_started name=%s%s", operation, suffix)
    try:
        yield
    except Exception as exc:
        elapsed = time.monotonic() - started
        logger.exception(
            "ERROR operation_failed name=%s elapsed=%.3fs exception=%s: %s",
            operation,
            elapsed,
            type(exc).__name__,
            redact_text(str(exc)),
        )
        if exc.__cause__ is not None:
            logger.debug(
                "CAUSE operation=%s exception=%s: %s",
                operation,
                type(exc.__cause__).__name__,
                redact_text(str(exc.__cause__)),
            )
        raise
    else:
        logger.debug(
            "CHANGED operation_completed name=%s elapsed=%.3fs",
            operation,
            time.monotonic() - started,
        )


def log_process_context(
    logger: logging.Logger,
    *,
    foreground: bool,
    runtime_path: Path | None = None,
    log_path: Path | None = None,
) -> None:
    """Log safe process/runtime context useful for reproducing a run."""
    logger.debug(
        "PROCESS python=%s pid=%s ppid=%s uid=%s cwd=%s mode=%s runtime=%s log=%s",
        platform.python_version(),
        os.getpid(),
        os.getppid(),
        os.getuid(),
        Path.cwd(),
        "foreground" if foreground else "background",
        runtime_path or "<unknown>",
        log_path or "<unknown>",
    )


def log_exception(logger: logging.Logger, message: str, exc: BaseException) -> None:
    """Log an exception with safe details and traceback at DEBUG level."""
    logger.error("%s: %s: %s", message, type(exc).__name__, redact_text(str(exc)))
    if exc.__cause__ is not None:
        logger.debug(
            "Cause: %s: %s",
            type(exc.__cause__).__name__,
            redact_text(str(exc.__cause__)),
        )
    logger.debug("Traceback for %s", message, exc_info=exc)


def get_log_path() -> Path:
    """Return the per-user persistent diagnostic log path."""
    return get_runtime_paths().supervisor_log


def configure_logging(verbose: bool) -> Path:
    """Configure file diagnostics and optional verbose terminal diagnostics."""
    log_path = get_log_path()
    log_path.parent.mkdir(parents=True, exist_ok=True)

    logger = logging.getLogger(_LOGGER_PREFIX)
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)
    logger.propagate = False

    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()

    formatter = logging.Formatter(
        "%(asctime)s %(levelname)s %(name)s %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    file_handler = logging.FileHandler(log_path)
    file_handler.setLevel(logging.DEBUG if verbose else logging.INFO)
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)

    if verbose:
        stream_handler = logging.StreamHandler(sys.stderr)
        stream_handler.setLevel(logging.DEBUG)
        stream_handler.setFormatter(logging.Formatter("[debug] %(message)s"))
        logger.addHandler(stream_handler)

    return log_path


def diagnose_startup_failure(config, child_pid: int, partial_handshake: str = "") -> str:
    """Collect actionable evidence when a background supervisor misses startup."""
    paths = get_runtime_paths()
    now = time.time()
    lines = ["Startup diagnosis", "", "Supervisor"]
    details: dict[str, str] = {"PID": str(child_pid)}
    alive = False
    try:
        os.kill(child_pid, 0)
        alive = True
    except OSError:
        pass
    details["State"] = "alive" if alive else "dead"
    try:
        ps = subprocess.run(
            ["ps", "-o", "pid=,ppid=,uid=,gid=,stat=,lstart=,etime=,args=", "-p", str(child_pid)],
            capture_output=True, text=True, check=False, timeout=5,
        )
        process_line = redact_text(ps.stdout.strip())
        if process_line:
            details["Process"] = process_line
    except (OSError, subprocess.TimeoutExpired) as exc:
        details["Process"] = f"inspection failed: {exc}"

    state = read_supervisor_state() or {}
    phase = str(state.get("phase", "unknown"))
    details["Phase"] = phase
    if state.get("last_progress_at"):
        age = max(0.0, now - float(state["last_progress_at"]))
        details["Last progress"] = f"{age:.1f}s ago"
    if state.get("last_completed_phase"):
        details["Last completed"] = str(state["last_completed_phase"])
    details["Iteration"] = str(state.get("iteration", "unknown"))
    details["Lock"] = "present" if paths.supervisor_lock.exists() else "absent"
    details["PID metadata"] = "matches" if paths.supervisor_pid.exists() else "absent"
    control_state = "unavailable"
    if paths.control_socket.exists():
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as control:
                control.settimeout(1)
                control.connect(str(paths.control_socket))
                control.sendall(b"status\n")
                response = control.recv(4096).decode(errors="replace")
            control_state = f"responding ({redact_text(response)})"
        except OSError as exc:
            control_state = f"stale/unresponsive ({exc})"
    details["Control socket"] = control_state
    details["Handshake transport"] = "anonymous startup pipe"
    if partial_handshake:
        details["Handshake"] = redact_text(partial_handshake)
    for key, value in details.items():
        lines.append(f"  {key:<16}{value}")

    lines.extend(["", "Log"])
    log_path = paths.supervisor_log
    lines.append(f"  Path             {log_path}")
    if log_path.exists():
        try:
            stat = log_path.stat()
            age = max(0.0, now - stat.st_mtime)
            lines.append(f"  Size             {stat.st_size} bytes")
            lines.append(f"  Last activity    {age:.1f}s ago")
            tail = log_path.read_text(errors="replace").splitlines()[-30:]
            if tail:
                lines.extend(["  ---- supervisor log tail ----"])
                lines.extend(f"  {redact_text(line)}" for line in tail)
                lines.append("  ---- end log tail ----")
        except OSError as exc:
            lines.append(f"  Read error        {exc}")
    else:
        lines.append("  State            file does not exist")

    lines.extend(["", "Component snapshot"])
    try:
        from .reconcile import Reconciler
        snapshot = Reconciler(config, verbose=True).inspect()
        lines.extend([
            f"  VM               {snapshot.vm.state.value} {snapshot.vm.public_ip or ''}".rstrip(),
            f"  Tunnel           {snapshot.tunnel.state.value} PID {snapshot.tunnel.pid or 'none'}",
            f"  Redsocks         {snapshot.redsocks.state.value}",
            f"  Routing          {snapshot.routing.state.value}",
            f"  Supervisor       {'alive' if snapshot.supervisor_running else 'absent'}",
        ])
    except Exception as exc:
        lines.append(f"  Snapshot failed   {type(exc).__name__}: {redact_text(str(exc))}")

    if alive and phase in {"STARTING", "ACQUIRING_LOCK", "RECONCILING"}:
        lines.extend(["", "Likely cause", "  Supervisor is alive but startup handshake has not completed."])
        if details.get("Control socket") == "unavailable":
            lines.append("  Control plane is unavailable; inspect the phase and log tail above.")
    elif not alive:
        lines.extend(["", "Likely cause", "  Supervisor exited before completing startup."])
    return "\n".join(lines)


def disable_terminal_logging() -> None:
    """Remove terminal handlers before a daemon closes its standard streams."""
    logger = logging.getLogger(_LOGGER_PREFIX)
    for handler in list(logger.handlers):
        if isinstance(handler, logging.StreamHandler) and not isinstance(
            handler, logging.FileHandler
        ):
            logger.removeHandler(handler)
            handler.close()
