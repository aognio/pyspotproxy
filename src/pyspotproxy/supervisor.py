"""SpotProxy Supervisor — continuous reconciliation loop.

The Supervisor runs the Reconciler in a loop, maintaining the SpotProxy service
toward the desired operational state. It:

- Periodically inspects and reconciles all components
- Detects and repairs: VM preemption, tunnel death, redsocks death, nftables drift
- Temporarily disables routing when proxy path is unhealthy
- Handles SIGTERM gracefully (stop loop only, do NOT destroy VM)

Used by:
    - pyspotproxy start (background)
    - pyspotproxy start --foreground (foreground)

Both use the SAME supervisor loop; the only difference is process/background behavior.
"""

import logging
import json
import os
import signal
import select
import time
import socket
import threading
from threading import Event
from pathlib import Path

from .config import Config
from .diagnostics import get_log_path, log_exception, log_process_context
from .reconcile import ReconciliationError, Reconciler
from .runtime import get_runtime_paths, write_supervisor_state


_logger = logging.getLogger(__name__)


class Supervisor:
    """Continuous reconciliation supervisor for SpotProxy.

    Runs the Reconciler in a loop with the configured monitoring interval.
    Handles SIGTERM gracefully — stops the loop without destroying the VM.

    This class is NOT the lifecycle command (start/stop). It is the engine
    that both commands share.
    """

    def __init__(
        self,
        config: Config,
        interval: int | None = None,
        verbose: bool = False,
        allow_sudo: bool | None = None,
    ) -> None:
        self._config = config
        self._interval = config.monitoring.interval if interval is None else interval
        self._verbose = verbose
        if allow_sudo is None:
            self._reconciler = Reconciler(config, verbose=verbose)
        else:
            self._reconciler = Reconciler(config, verbose=verbose, allow_sudo=allow_sudo)
        self._running = Event()
        self._stop_event = Event()
        self._started = Event()
        self._exit_code = 0
        self._last_health: str | None = None
        self._state = "CONVERGING"
        self._phase = "STARTING"
        self._phase_entered = time.monotonic()
        self._last_progress = self._phase_entered
        self._last_progress_at = time.time()
        self._last_completed_phase = ""
        self._iteration = 0
        self._reconciler.progress_callback = self._update_phase
        self._control_socket: socket.socket | None = None
        self._control_thread: threading.Thread | None = None
        self._reprovision_requested = threading.Event()
        self._reprovision_in_progress = False
        self._reprovision_request_id: str | None = None
        self._reprovision_completed_request_id: str | None = None
        self._last_message = ""

    def run(self, console=None, startup_fd: int | None = None) -> int:
        """Run the supervisor loop.

        This is the main entry point for both foreground and background modes.
        Returns the exit code (0 = clean, non-zero = error).

        Args:
            console: Optional CLIConsole for output during reconciliation.
        """
        self._running.set()
        self._stop_event.clear()
        self._started.set()
        self._update_phase("STARTING")

        _logger.info("Supervisor starting, interval=%ds", self._interval)
        log_process_context(
            _logger,
            foreground=startup_fd is None,
            runtime_path=get_runtime_paths().base_dir,
            log_path=get_log_path(),
        )
        _logger.debug(
            "Supervisor started pid=%s verbose=%s startup_handshake=%s",
            os.getpid(),
            self._verbose,
            startup_fd is not None,
        )
        self._write_pid()
        self._update_phase("STARTING_CONTROL_SOCKET")
        if not self._start_control_socket():
            self._state = "FAILED"
            self._exit_code = 1
            self._notify_startup(startup_fd, False, "Control socket could not be initialized", iteration=0)
            self._clear_pid()
            return self._exit_code
        self._update_phase("ACQUIRING_LOCK")
        _logger.debug("Supervisor bootstrap complete; control socket is authoritative")

        if console:
            console.detail(f"Supervisor PID {os.getpid()}")

        iteration = 0
        try:
            while self._running.is_set():
                iteration += 1
                self._iteration = iteration
                self._update_phase("RECONCILING")
                _logger.debug("Reconciliation pass #%d", iteration)
                reprovision_started = False

                try:
                    if self._reprovision_requested.is_set():
                        self._reprovision_requested.clear()
                        reprovision_started = True
                        self._reprovision_in_progress = True
                        self._state = "CONVERGING"
                        self._update_phase("REPROVISIONING")
                        result = self._reconciler.reprovision_full()
                        self._reprovision_in_progress = False
                        self._reprovision_completed_request_id = self._reprovision_request_id
                    else:
                        result = self._reconciler.reconcile_full(enable_routing=True)
                    health = "HEALTHY" if result.success else "DEGRADED"
                    if self._last_health and self._last_health != health:
                        _logger.debug(
                            "STATE %s -> %s", self._last_health, health
                        )
                    self._last_health = health
                    self._state = "OPERATIONAL" if result.success else "DEGRADED"
                    self._last_message = result.message
                    self._update_phase("OPERATIONAL" if result.success else "DEGRADED")
                    _logger.debug(
                        "Reconciliation result changed=%s healthy=%s components=%s elapsed=%s",
                        getattr(result, "changed", 0),
                        result.success,
                        getattr(result, "components", {}),
                        getattr(result, "elapsed", None),
                    )
                    self._notify_startup(
                        startup_fd,
                        result.success,
                        result.message,
                        iteration=iteration,
                        elapsed=getattr(result, "elapsed", None),
                    )
                    if console:
                        if result.success:
                            console.detail(f"[{iteration}] OK: {result.message}")
                        else:
                            console.detail(f"[{iteration}] DEGRADED: {result.message}")
                except ReconciliationError as e:
                    self._reprovision_in_progress = False
                    if reprovision_started and self._reprovision_request_id is not None:
                        self._reprovision_completed_request_id = self._reprovision_request_id
                    self._last_message = str(e)
                    log_exception(_logger, "Reconciliation failed", e)
                    self._notify_startup(
                        startup_fd, False, str(e), iteration=iteration
                    )
                    if console:
                        console.detail(f"[{iteration}] ERROR: {e}")
                    self._state = (
                        "CONVERGING"
                        if self._phase in {
                            "CHECKING_VM", "PROVISIONING_VM", "WAITING_FOR_VM",
                            "PREPARING_SSH", "WAITING_FOR_SSH",
                        }
                        else "DEGRADED"
                    )
                    self._exit_code = 1
                except Exception as e:
                    self._reprovision_in_progress = False
                    if reprovision_started and self._reprovision_request_id is not None:
                        self._reprovision_completed_request_id = self._reprovision_request_id
                    self._last_message = f"{type(e).__name__}: {e}"
                    log_exception(_logger, "Unexpected reconciliation failure", e)
                    self._notify_startup(
                        startup_fd,
                        False,
                        f"{type(e).__name__}: {e}",
                        iteration=iteration,
                    )
                    self._state = "DEGRADED"
                    self._exit_code = 1

                startup_fd = None
                self._update_phase("SLEEPING")
                _logger.debug(
                    "Sleeping %ss before next reconciliation pass",
                    max(0, self._interval),
                )
                self._wait_for_interval()
        finally:
            self._update_phase("STOPPING")
            self._stop_control_socket()
            _logger.info("Supervisor stopping cleanly")
            self._clear_pid()
        return self._exit_code

    def _wait_for_interval(self) -> None:
        """Wait for the monitoring interval, responding to signals."""
        self._stop_event.wait(max(0, self._interval))

    def _notify_startup(
        self,
        startup_fd: int | None,
        success: bool,
        message: str,
        *,
        iteration: int,
        elapsed: float | None = None,
    ) -> None:
        if startup_fd is None:
            return
        payload = json.dumps(
            {
                "success": success,
                "message": message,
                "pid": os.getpid(),
                "ppid": os.getppid(),
                "iteration": iteration,
                "log_path": str(get_log_path()),
                "handshake": "ready" if success else "degraded",
                "elapsed": elapsed if isinstance(elapsed, (int, float)) else None,
            }
        )
        try:
            os.write(startup_fd, (payload + "\n").encode())
        except OSError:
            pass

    def stop(self) -> None:
        """Signal the supervisor loop to stop.

        This does NOT destroy the VM. It only stops the reconciliation loop.
        """
        _logger.info("Supervisor stop requested")
        self._running.clear()
        self._stop_event.set()

    def started(self) -> bool:
        """Return True once the supervisor has started running."""
        return self._started.is_set()

    def _write_pid(self) -> None:
        """Write the supervisor PID to the runtime file."""
        from .runtime import get_runtime_paths
        paths = get_runtime_paths()
        try:
            paths.base_dir.mkdir(parents=True, exist_ok=True)
            paths.supervisor_pid.write_text(str(os.getpid()))
        except OSError as e:
            _logger.warning("Could not write supervisor PID file: %s", e)

    def _clear_pid(self) -> None:
        """Remove the supervisor PID file."""
        from .runtime import get_runtime_paths
        paths = get_runtime_paths()
        try:
            paths.supervisor_pid.unlink(missing_ok=True)
        except OSError:
            pass

    def _update_phase(self, phase: str) -> None:
        now = time.monotonic()
        if phase != self._phase:
            self._last_completed_phase = self._phase
            self._phase = phase
            self._phase_entered = now
        self._last_progress = now
        self._last_progress_at = time.time()
        try:
            write_supervisor_state(
                pid=os.getpid(),
                ppid=os.getppid(),
                phase=self._phase,
                phase_entered=self._phase_entered,
                last_progress=self._last_progress,
                last_progress_at=time.time(),
                iteration=self._iteration,
                last_completed_phase=self._last_completed_phase,
                updated_at=time.time(),
            )
        except OSError as exc:
            _logger.debug("Could not write supervisor progress state: %s", exc)

    def _start_control_socket(self) -> bool:
        from .runtime import get_runtime_paths as runtime_paths
        path = runtime_paths().control_socket
        if not isinstance(path, (str, bytes, Path)):
            # Some embedders provide runtime paths without a control socket.
            # The anonymous startup pipe remains a compatibility fallback.
            _logger.debug("Control socket path unavailable; using startup pipe fallback")
            return True
        try:
            path = os.fspath(path)
            if os.path.exists(path):
                os.unlink(path)
            control = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            control.bind(path)
            os.chmod(path, 0o600)
            control.listen(4)
            control.settimeout(0.2)
            self._control_socket = control
            self._control_thread = threading.Thread(
                target=self._control_loop, name="pyspotproxy-control", daemon=True
            )
            self._control_thread.start()
            _logger.debug("Control socket ready path=%s mode=0600", path)
            return True
        except (OSError, TypeError) as exc:
            _logger.debug("Control socket unavailable path=%s error=%s", path, exc)
            return False

    def _control_loop(self) -> None:
        while self._running.is_set() and self._control_socket is not None:
            try:
                connection, _ = self._control_socket.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with connection:
                try:
                    command = connection.recv(128).decode(errors="replace").strip()
                    if command == "reprovision":
                        if self._reprovision_requested.is_set() or self._reprovision_in_progress:
                            response = {
                                "accepted": False,
                                "reason": "reprovision already in progress",
                                "request_id": self._reprovision_request_id,
                            }
                        else:
                            self._reprovision_request_id = f"reprovision-{time.time_ns()}"
                            self._reprovision_requested.set()
                            response = {
                                "accepted": True,
                                "request_id": self._reprovision_request_id,
                            }
                        connection.sendall(json.dumps(response).encode())
                        continue
                    state = {
                        "pid": os.getpid(),
                        "state": self._state,
                        "health": self._state,
                        "operational": self._state == "OPERATIONAL",
                        "phase": self._phase,
                        "iteration": self._iteration,
                        "last_completed_phase": self._last_completed_phase,
                        "last_progress": self._last_progress,
                        "phase_entered_at": self._phase_entered,
                        "last_progress_at": self._last_progress_at,
                        "log_path": str(get_log_path()),
                        "reprovision_requested": self._reprovision_requested.is_set(),
                        "reprovision_in_progress": self._reprovision_in_progress,
                        "request_id": self._reprovision_request_id,
                        "reprovision_completed_request_id": self._reprovision_completed_request_id,
                        "message": self._last_message,
                    }
                    connection.sendall(json.dumps(state).encode())
                except OSError:
                    pass

    def _stop_control_socket(self) -> None:
        control = self._control_socket
        self._control_socket = None
        if control is not None:
            try:
                control.close()
            except OSError:
                pass
        if self._control_thread is not None:
            self._control_thread.join(timeout=1)
        try:
            from .runtime import get_runtime_paths as runtime_paths
            path = runtime_paths().control_socket
            if isinstance(path, (str, bytes, os.PathLike)):
                os.unlink(os.fspath(path))
        except (FileNotFoundError, OSError, TypeError):
            pass


def run_supervisor(
    config: Config,
    interval: int | None = None,
    startup_fd: int | None = None,
    verbose: bool = False,
    allow_sudo: bool | None = None,
) -> int:
    """Run the supervisor directly (foreground mode).

    Used by:
        pyspotproxy start --foreground
        Supervisor loop in foreground

    Args:
        config: SpotProxy configuration
        interval: Override monitoring interval

    Returns:
        Exit code (0 = clean shutdown, non-zero = error)
    """
    if allow_sudo is None:
        supervisor = Supervisor(config, interval, verbose=verbose)
    else:
        supervisor = Supervisor(config, interval, verbose=verbose, allow_sudo=allow_sudo)

    def sigterm_handler(signum, frame):
        _logger.info("Received SIGTERM, stopping supervisor...")
        supervisor.stop()

    def sigint_handler(signum, frame):
        _logger.info("Received SIGINT, stopping supervisor...")
        supervisor.stop()

    signal.signal(signal.SIGTERM, sigterm_handler)
    signal.signal(signal.SIGINT, sigint_handler)

    try:
        return supervisor.run(startup_fd=startup_fd)
    finally:
        release_supervisor_lock()


def is_supervisor_running() -> bool:
    """Check if a supervisor process is currently running."""
    from .runtime import get_runtime_paths
    paths = get_runtime_paths()
    if not paths.supervisor_pid.exists():
        return False
    try:
        pid = int(paths.supervisor_pid.read_text().strip())
        os.kill(pid, 0)
        return True
    except (ValueError, OSError, ProcessLookupError, PermissionError):
        try:
            paths.supervisor_pid.unlink(missing_ok=True)
        except OSError:
            pass
        return False


def ensure_single_supervisor() -> bool:
    """Ensure only one supervisor runs at a time.

    Uses a lock file. Returns True if we acquired the lock, False if
    another supervisor is already running.
    """
    from .runtime import get_runtime_paths
    paths = get_runtime_paths()
    try:
        paths.base_dir.mkdir(parents=True, exist_ok=True)
    except OSError:
        return False

    if paths.supervisor_lock.exists():
        if is_supervisor_running():
            return False
        try:
            paths.supervisor_lock.unlink()
        except OSError:
            return False

    try:
        paths.supervisor_lock.write_text(str(os.getpid()))
        return True
    except OSError:
        return False


def release_supervisor_lock() -> None:
    """Release the supervisor lock."""
    from .runtime import get_runtime_paths
    paths = get_runtime_paths()
    try:
        paths.supervisor_lock.unlink(missing_ok=True)
    except OSError:
        pass
