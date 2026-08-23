import argparse
import json
import logging
import os
import socket
import signal
import sys
import time

from .cli import CLIConsole
from .cli.parser import _preparse_presentation_args, SpotProxyArgumentParser
from .cloud.gcp import GCPCompute
from .config import Config
from .config_editor import ConfigEditor
from .diagnostics import (
    configure_logging,
    diagnose_startup_failure,
    disable_terminal_logging,
    get_log_path,
    log_exception,
    log_process_context,
)
from .doctor import (
    CheckContext,
    Doctor,
    DoctorCheckStatus,
    DoctorReport,
)
from .monitoring import SpotProxyMonitor
from .proxy import ProxyChecker
from .reconcile import ReconciliationError, Reconciler
from .routing import NftablesRouter, RedsocksManager, RoutingStatus, TransparentPathProbe, UserStatus
from .runtime import OperationalState, SystemState
from .runtime import get_runtime_paths, load_vm_identity, save_vm_identity
from .runtime_options import RuntimeOptions, PrivilegeUnavailable, PrivilegedRunner
from .ssh import HostKeyError, SSHConnectionError, SSHProvisioner, SSHReadinessError, SSHTimeoutError
from .ssh.hostkeys import HostKeyRepairDecision
from .supervisor import (
    Supervisor,
    ensure_single_supervisor,
    is_supervisor_running,
    release_supervisor_lock,
    run_supervisor,
)
from .tunnel import SSHTunnel, TunnelError
from .tunnel.ssh import ManagedTunnel


STARTUP_EXPECTED_SECONDS = 30
STARTUP_MAX_WAIT_SECONDS = 150
STARTUP_POLL_SECONDS = 1
BOOTSTRAP_WAIT_SECONDS = 10


def _control_status() -> dict[str, object] | None:
    """Read the supervisor's cheap runtime snapshot, if it is available."""
    path = get_runtime_paths().control_socket
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as control:
            control.settimeout(1)
            control.connect(str(path))
            control.sendall(b"status\n")
            data = control.recv(8192)
        return json.loads(data.decode())
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return None


def _control_request(command: str) -> dict[str, object] | None:
    path = get_runtime_paths().control_socket
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as control:
            control.settimeout(2)
            control.connect(str(path))
            control.sendall((command + "\n").encode())
            return json.loads(control.recv(8192).decode())
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return None


def _process_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except (OSError, ProcessLookupError, PermissionError):
        return False


def _format_startup_state(state: dict[str, object]) -> str:
    phase = state.get("phase", "unknown")
    status = state.get("state", "CONVERGING")
    iteration = state.get("iteration", 0)
    return f"state={status.lower()} phase={phase} pass={iteration}"


def _wait_for_operational_readiness(
    config: Config,
    console: CLIConsole,
    pid: int,
    *,
    verbose: bool,
    request_id: str | None = None,
) -> tuple[str, dict[str, object] | None]:
    """Wait for operational state without confusing patience with health."""
    started = time.monotonic()
    concern_reported = False
    last_phase = None
    state: dict[str, object] | None = None

    while time.monotonic() - started < STARTUP_MAX_WAIT_SECONDS:
        elapsed = time.monotonic() - started
        if not _process_alive(pid):
            return "FAILED", state

        state = _control_status()
        if state:
            phase = state.get("phase")
            if verbose and phase != last_phase:
                console.debug(
                    f"startup phase={phase} elapsed={elapsed:.1f}s "
                    f"{_format_startup_state(state)}"
                )
                last_phase = phase
            request_complete = (
                request_id is None
                or state.get("reprovision_completed_request_id") == request_id
            )
            if request_complete and (state.get("state") == "OPERATIONAL" or state.get("operational") is True):
                return "OPERATIONAL", state
            if request_complete and state.get("state") == "FAILED":
                return "FAILED", state
            if request_complete and state.get("state") == "DEGRADED":
                return "DEGRADED", state

        if elapsed >= STARTUP_EXPECTED_SECONDS and not concern_reported:
            concern_reported = True
            console.warning("SpotProxy is taking longer than usual to become ready")
            if state:
                console.detail(f"  {_format_startup_state(state)} elapsed={elapsed:.0f}s")
            console.detail("  Still waiting for operational readiness...")

        time.sleep(STARTUP_POLL_SECONDS)

    return "CONVERGING", state


def service_status(config: Config, console: CLIConsole, *, allow_sudo: bool | None = None) -> None:
    """Show comprehensive SpotProxy operational status.

    This is the top-level status command that shows:
    - Supervisor state
    - Cloud VM state
    - Tunnel state
    - redsocks state
    - Routing state
    - Proxy health
    """
    reconciler = Reconciler(config, allow_sudo=True if allow_sudo is None else allow_sudo)
    state = reconciler.inspect()

    if state.operational == OperationalState.HEALTHY:
        console.success("SpotProxy running")
    elif state.operational == OperationalState.DEGRADED:
        console.warning("SpotProxy degraded")
    else:
        console.warning("SpotProxy stopped")

    console.print()

    if state.supervisor_running:
        console.kv("Supervisor", f"PID {state.supervisor_pid}")
    else:
        console.kv("Supervisor", "not running")

    vm = state.vm
    if vm.exists:
        sym = console._symbols["running"] if vm.running else console._symbols["inactive"]
        console.kv("Spot VM", f"{sym} {vm.public_ip or 'no IP'}")
    else:
        console.kv("Spot VM", f"{console._symbols['warning']} absent")

    tunnel = state.tunnel
    if tunnel.running:
        if tunnel.healthy:
            console.kv("Tunnel", f"{console._symbols['running']} healthy")
            if tunnel.target_ip:
                console.kv("Exit IP", tunnel.target_ip)
        else:
            console.kv("Tunnel", f"{console._symbols['warning']} stale/unknown")
    else:
        console.kv("Tunnel", f"{console._symbols['inactive']} stopped")

    redsocks = state.redsocks
    if redsocks.listening:
        console.kv("Redsocks", f"{console._symbols['running']} listening")
    else:
        console.kv("Redsocks", f"{console._symbols['inactive']} stopped")

    routing = state.routing
    if routing.active:
        console.kv("Routing", f"{console._symbols['running']} active")
        console.kv("Users", f"{routing.users_runtime} routed")
    else:
        console.kv("Routing", f"{console._symbols['inactive']} disabled")

    console.kv("Log", str(get_log_path()))


def service_start(
    config: Config,
    console: CLIConsole,
    foreground: bool = False,
    verbose: bool = False,
    allow_sudo: bool | None = None,
) -> None:
    """Start SpotProxy as a managed service.

    Args:
        config: SpotProxy configuration
        console: CLI console for output
        foreground: If True, run supervisor directly. If False, daemonize.
    """
    if is_supervisor_running():
        logging.getLogger("pyspotproxy").debug(
            "DECIDED supervisor already running; reusing existing process"
        )
        console.success("SpotProxy is already running")
        console.print()
        service_status(config, console)
        return

    if not ensure_single_supervisor():
        logging.getLogger("pyspotproxy").debug(
            "DECIDED supervisor lock held; refusing duplicate supervisor"
        )
        console.warning("Another supervisor process is starting")
        service_status(config, console)
        return

    console.print()
    console.operation("Starting SpotProxy...")
    log = logging.getLogger("pyspotproxy")
    log_process_context(
        log,
        foreground=foreground,
        runtime_path=get_runtime_paths().base_dir,
        log_path=get_log_path(),
    )
    log.debug(
        "SUPERVISOR launch mode=%s bootstrap_timeout=%ss expected_readiness=%ss max_readiness=%ss log=%s",
        "foreground" if foreground else "background",
        BOOTSTRAP_WAIT_SECONDS,
        STARTUP_EXPECTED_SECONDS,
        STARTUP_MAX_WAIT_SECONDS,
        get_log_path(),
    )

    if foreground:
        console.detail("Running in foreground mode")
        if verbose:
            if allow_sudo is None:
                exit_code = run_supervisor(config, verbose=True)
            else:
                exit_code = run_supervisor(config, verbose=True, allow_sudo=allow_sudo)
        else:
            if allow_sudo is None:
                exit_code = run_supervisor(config)
            else:
                exit_code = run_supervisor(config, allow_sudo=allow_sudo)
        sys.exit(exit_code)

    read_fd, write_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(read_fd)
        os.setsid()
        disable_terminal_logging()
        os.close(0)
        os.close(1)
        os.close(2)
        devnull = os.open("/dev/null", os.O_RDWR)
        os.dup2(devnull, 0)
        os.dup2(devnull, 1)
        os.dup2(devnull, 2)
        os.close(devnull)

        try:
            if allow_sudo is None:
                exit_code = run_supervisor(config, startup_fd=write_fd, verbose=verbose)
            else:
                exit_code = run_supervisor(config, startup_fd=write_fd, verbose=verbose, allow_sudo=allow_sudo)
        except Exception as exc:
            log_exception(log, "Background supervisor failed before startup", exc)
            failure = json.dumps(
                {
                    "success": False,
                    "message": f"{type(exc).__name__}: {exc}",
                    "pid": os.getpid(),
                    "ppid": os.getppid(),
                    "handshake": "failed",
                    "log_path": str(get_log_path()),
                }
            )
            try:
                os.write(write_fd, (failure + "\n").encode())
            except OSError:
                pass
            raise
        finally:
            os.close(write_fd)
            release_supervisor_lock()
        os._exit(exit_code)

    os.close(write_fd)
    log.debug(
        "SUPERVISOR spawned pid=%s bootstrap=waiting timeout=%ss log=%s",
        pid,
        BOOTSTRAP_WAIT_SECONDS,
        get_log_path(),
    )
    bootstrap_deadline = time.monotonic() + BOOTSTRAP_WAIT_SECONDS
    bootstrap_state = None
    while time.monotonic() < bootstrap_deadline:
        if not _process_alive(pid):
            break
        bootstrap_state = _control_status()
        if bootstrap_state is not None:
            break
        time.sleep(0.2)

    try:
        os.close(read_fd)
    except OSError:
        pass

    if bootstrap_state is None:
        log.error("SUPERVISOR bootstrap failed pid=%s log=%s", pid, get_log_path())
        console.error("SpotProxy supervisor failed to initialize")
        if verbose:
            console.print()
            console.print(diagnose_startup_failure(config, pid))
        sys.exit(1)

    console.success(f"SpotProxy supervisor started (PID {pid})")
    console.detail(f"  State: {_format_startup_state(bootstrap_state)}")
    console.detail(f"  Log: {get_log_path()}")
    log.debug("SUPERVISOR bootstrap confirmed via control socket state=%s", bootstrap_state)

    readiness, final_state = _wait_for_operational_readiness(
        config, console, pid, verbose=verbose
    )
    if readiness == "FAILED":
        console.error("SpotProxy supervisor stopped while becoming ready")
        if verbose:
            console.print()
            console.print(diagnose_startup_failure(config, pid))
        sys.exit(1)

    if readiness == "DEGRADED":
        console.error("SpotProxy became degraded during startup")
        if verbose:
            console.print()
            console.print(diagnose_startup_failure(config, pid))
        sys.exit(1)

    if readiness == "OPERATIONAL":
        console.success("SpotProxy operational")
        if final_state:
            console.detail(f"  {_format_startup_state(final_state)}")
    else:
        console.warning("SpotProxy is still converging")
        console.detail(
            f"  Supervisor remains active and will continue reconciliation in background."
        )
        console.detail("  Run `pyspotproxy status` to check progress.")


def service_stop(config: Config, console: CLIConsole, *, allow_sudo: bool | None = None) -> None:
    """Stop SpotProxy completely.

    This intentionally destroys the VM and converges toward the DOWN state.
    Safe and idempotent when already stopped.

    This is NOT the same as SIGTERM (which only stops the supervisor loop).
    """
    console.print()
    console.operation("Stopping SpotProxy...")

    from .runtime import get_runtime_paths
    paths = get_runtime_paths()

    if is_supervisor_running():
        console.detail("Stopping supervisor...")
        try:
            pid = int(paths.supervisor_pid.read_text().strip())
            os.kill(pid, signal.SIGTERM)
            for _ in range(5):
                if not is_supervisor_running():
                    break
                time.sleep(0.5)
        except (ValueError, OSError, ProcessLookupError):
            pass

    console.print()
    console.operation("Removing routing...")
    router = NftablesRouter(allow_sudo=True if allow_sudo is None else allow_sudo)
    try:
        router.disable()
        console.success("Routing removed")
    except Exception as e:
        console.warning(f"Could not remove routing: {e}")

    console.operation("Stopping tunnel...")
    managed = ManagedTunnel(config.ssh, config.tunnel)
    try:
        managed.stop()
        console.success("Tunnel stopped")
    except TunnelError:
        console.warning("Tunnel already stopped or not owned by spotproxy")
    except Exception as e:
        console.warning(f"Could not stop tunnel: {e}")

    console.operation("Destroying Spot VM...")
    compute = GCPCompute(config.cloud.gcp)
    name = config.cloud.gcp.instance.name
    try:
        if compute.delete_instance_by_name(name):
            console.success("VM destroyed")
        else:
            console.warning("VM does not exist")
    except Exception as e:
        console.warning(f"Could not destroy VM: {e}")

    console.operation("Cleaning runtime state...")
    try:
        paths.supervisor_pid.unlink(missing_ok=True)
        paths.supervisor_lock.unlink(missing_ok=True)
    except OSError:
        pass
    console.success("Runtime cleaned")

    console.print()
    console.success("SpotProxy stopped")


def tunnel_status(compute: GCPCompute, config: Config, console: CLIConsole) -> None:
    """Show current tunnel status."""
    managed = ManagedTunnel(config.ssh, config.tunnel)
    info = managed.status()

    if info.running:
        console.success("Tunnel is running")
        console.kv("PID", str(info.pid))
        if info.target_host:
            console.kv("Host", info.target_host)
        if info.target_ip:
            console.kv("IP", info.target_ip)
        console.kv("Bind", f"{info.bind_host}:{info.bind_port}")
        console.kv("Owned by spotproxy", "yes" if info.owned_by_spotproxy else "no (unknown process)")
        if info.process_info:
            console.detail(f"Process: {info.process_info}")
    else:
        console.warning("Tunnel is not running")
        console.kv("Expected bind", f"{info.bind_host}:{info.bind_port}")


def tunnel_check(compute: GCPCompute, config: Config, console: CLIConsole) -> None:
    """Deeply diagnose the existing tunnel without starting a new one."""
    current_ip = _get_vm_public_ip(compute, config)
    current_instance = compute.get_instance(config.cloud.gcp.instance.name)
    tracked_identity = load_vm_identity() or {}
    current_identity = current_instance.instance_id if current_instance else None
    if current_identity and tracked_identity.get("instance_id") == current_identity:
        identity_status = "UNCHANGED"
    elif current_identity:
        identity_status = "REPLACED" if tracked_identity.get("instance_id") else "NEW"
    else:
        identity_status = "UNKNOWN"
    from .tunnel.diagnostics import TunnelDiagnoser

    diagnosis = TunnelDiagnoser(
        config.ssh,
        config.tunnel,
        config.proxy,
    ).diagnose(
        current_ip,
        vm_instance_id=current_identity,
        previous_instance_id=tracked_identity.get("instance_id"),
        vm_identity_status=identity_status,
    )
    if diagnosis.classification in {"PYSPOTPROXY_TUNNEL", "ADOPTABLE_MATCHING_TUNNEL"} and (
        diagnosis.proxy is None or diagnosis.proxy.reachable
    ):
        console.success("Tunnel is healthy")
    elif diagnosis.classification == "NONE" and not is_supervisor_running() and not NftablesRouter().is_active():
        console.info("SpotProxy is stopped; persistent tunnel is intentionally absent")
    else:
        console.error("Persistent tunnel unavailable")
    console.kv("VM", current_ip or "not running/not found")
    console.kv("Classification", diagnosis.classification)
    console.kv("Bind", f"{config.tunnel.bind_host}:{config.tunnel.bind_port}")
    console.kv("Known hosts", diagnosis.known_hosts)
    console.kv("SSH", "reachable" if diagnosis.ssh_reachable else "unreachable" if diagnosis.ssh_reachable is False else "not checked")
    if diagnosis.ssh_classification:
        console.kv("SSH classification", diagnosis.ssh_classification)
    if diagnosis.vm_identity_status != "UNKNOWN":
        console.kv("VM identity", diagnosis.vm_identity_status)
    if diagnosis.info.pid:
        console.kv("PID", str(diagnosis.info.pid))
    if diagnosis.info.target_ip:
        console.kv("Tunnel target", diagnosis.info.target_ip)
    if diagnosis.proxy:
        console.kv("Proxy", "verified" if diagnosis.proxy.reachable else f"failed: {diagnosis.proxy.error}")
        if diagnosis.proxy.observed_ip:
            console.kv("Observed exit IP", diagnosis.proxy.observed_ip)
    if diagnosis.cause:
        console.kv("Cause", diagnosis.cause)
    if diagnosis.ssh_stderr:
        console.kv("SSH stderr", diagnosis.ssh_stderr)
    intentionally_stopped = (
        diagnosis.classification == "NONE"
        and not is_supervisor_running()
        and not NftablesRouter().is_active()
    )
    if (
        diagnosis.classification not in {"PYSPOTPROXY_TUNNEL", "ADOPTABLE_MATCHING_TUNNEL"}
        and not intentionally_stopped
    ):
        sys.exit(1)


def tunnel_start(compute: GCPCompute, config: Config, console: CLIConsole) -> None:
    """Start a persistent tunnel to the Spot VM."""
    name = config.cloud.gcp.instance.name
    instance = compute.get_instance(name)

    if not instance:
        console.error(f"VM '{name}' does not exist. Run 'pyspotproxy provision' first.")
        sys.exit(1)

    health = compute.health(instance)
    if not health.running:
        console.error(f"VM '{name}' is not running.")
        sys.exit(1)

    if not health.public_ip:
        console.error(f"VM '{name}' has no public IP.")
        sys.exit(1)

    ssh_provisioner = SSHProvisioner(config.ssh)
    reachable = ssh_provisioner.test(health.public_ip)
    if not reachable.reachable:
        console.error("SSH is not reachable")
        sys.exit(1)

    managed = ManagedTunnel(config.ssh, config.tunnel)

    try:
        with console.status(f"Starting tunnel to {health.public_ip}..."):
            managed.start(health.public_ip, health.public_ip)
        console.success("Tunnel started")
        console.kv("Bind", f"{config.tunnel.bind_host}:{config.tunnel.bind_port}")
    except TunnelError as e:
        console.error(f"Tunnel error: {e}")
        sys.exit(1)


def tunnel_stop(compute: GCPCompute, config: Config, console: CLIConsole) -> None:
    """Stop the pyspotproxy-owned tunnel."""
    managed = ManagedTunnel(config.ssh, config.tunnel)
    info = managed.status()

    if not info.running:
        console.warning("Tunnel is not running")
        return

    try:
        managed.stop()
        console.success("Tunnel stopped")
    except TunnelError as e:
        console.error(f"Cannot stop tunnel: {e}")
        sys.exit(1)


def tunnel_restart(compute: GCPCompute, config: Config, console: CLIConsole) -> None:
    """Restart tunnel to the current Spot VM."""
    name = config.cloud.gcp.instance.name
    instance = compute.get_instance(name)

    if not instance:
        console.error(f"VM '{name}' does not exist. Run 'pyspotproxy provision' first.")
        sys.exit(1)

    health = compute.health(instance)
    if not health.running:
        console.error(f"VM '{name}' is not running.")
        sys.exit(1)

    if not health.public_ip:
        console.error(f"VM '{name}' has no public IP.")
        sys.exit(1)

    managed = ManagedTunnel(config.ssh, config.tunnel)

    try:
        with console.status("Restarting tunnel..."):
            managed.restart(health.public_ip, health.public_ip)
        console.success("Tunnel restarted")
        console.kv("Bind", f"{config.tunnel.bind_host}:{config.tunnel.bind_port}")
    except TunnelError as e:
        console.error(f"Tunnel error: {e}")
        sys.exit(1)


def provision(compute: GCPCompute, config: Config, console: CLIConsole, *, allow_sudo: bool = False) -> None:
    name = config.cloud.gcp.instance.name
    reconciler = Reconciler(config, verbose=getattr(console, "_verbose", False), allow_sudo=allow_sudo)
    try:
        with console.status(f"Preparing Spot VM '{name}'..."):
            reconciler.reconcile_vm()
        instance = compute.get_instance(name)
        health = compute.health(instance)
        if not health.public_ip:
            raise ReconciliationError(f"VM '{name}' has no public IP")
        console.success("Spot VM ready")
        ssh_provisioner = reconciler._ssh_provisioner
        with console.status("Provisioning remote server..."):
            ssh_provisioner.provision(health.public_ip)
        console.success("SpotProxy server ready")
        console.print()
        console.kv("Public IP", health.public_ip)
    except (ReconciliationError, HostKeyError, SSHTimeoutError, SSHReadinessError, SSHConnectionError) as exc:
        console.error(f"SSH/VM provisioning failed: {exc}")
        if getattr(console, "_verbose", False):
            console.detail(f"  {type(exc).__name__}")
        sys.exit(1)
    except Exception as exc:
        console.error(f"VM provisioning failed: {exc}")
        sys.exit(1)


def reprovision(config: Config, console: CLIConsole, *, verbose: bool = False, allow_sudo: bool = False) -> None:
    """Request or execute a serialized destructive VM replacement."""
    console.operation("Reprovisioning SpotProxy...")
    supervisor_running = is_supervisor_running()
    request = _control_request("reprovision") if supervisor_running else None

    if supervisor_running and request is None:
        console.error("Supervisor is running but its control socket is unavailable")
        sys.exit(1)

    if request is not None:
        if not request.get("accepted"):
            console.error(
                f"Reprovision already in progress (request {request.get('request_id', 'unknown')})"
            )
            sys.exit(1)
        request_id = request.get("request_id", "unknown")
        console.debug(f"Request ID={request_id}")
        state = _control_status() or {}
        pid = state.get("pid")
        if pid:
            console.debug(f"Supervisor PID={pid}")
        started = time.monotonic()
        result, final_state = _wait_for_operational_readiness(
            config, console, int(pid or 0), verbose=verbose, request_id=str(request_id)
        )
        if result == "OPERATIONAL":
            console.success(f"SpotProxy reprovisioned in {time.monotonic() - started:.1f}s")
            return
        if result == "CONVERGING":
            console.warning("Reprovisioning is taking unusually long; supervisor continues reconciling")
            return
        phase = (final_state or {}).get("phase", "unknown")
        message = (final_state or {}).get("message", "operational readiness was not reached")
        console.error(f"Reprovision failed during {phase}: {message}")
        sys.exit(1)

    reconciler = Reconciler(config, verbose=verbose, allow_sudo=allow_sudo)
    previous_phase: str | None = None

    def show_phase(phase: str) -> None:
        nonlocal previous_phase
        if phase != previous_phase:
            console.debug(f"reconciliation phase={phase}")
            previous_phase = phase

    reconciler.progress_callback = show_phase
    try:
        result = reconciler.reprovision_full()
    except ReconciliationError as exc:
        console.error(f"Reprovision failed: {exc}")
        sys.exit(1)
    console.success(result.message)
    if not is_supervisor_running():
        service_start(config, console, verbose=verbose, allow_sudo=allow_sudo)


def vm_status(compute: GCPCompute, config: Config, console: CLIConsole) -> None:
    """Show the Spot VM status (low-level)."""
    name = config.cloud.gcp.instance.name
    health = compute.health_by_instance_name(name)

    if health.exists:
        sym = console._symbols["running"]
        console.print(f"{sym} {name}")
        console.kv("Status", "RUNNING" if health.running else "STOPPED")
        if health.public_ip:
            console.kv("Public IP", health.public_ip)
    else:
        sym = console._symbols["inactive"]
        console.print(f"{sym} {name}")
        console.print(f"  [secondary]Instance does not exist[/secondary]")


def monitor(
    compute: GCPCompute,
    config: Config,
    console: CLIConsole,
) -> None:
    from datetime import datetime

    name = config.cloud.gcp.instance.name

    console.info("Press Ctrl+C to stop monitoring")

    prev_health = None
    try:
        while True:
            health = compute.health_by_instance_name(name)
            timestamp = datetime.now().strftime("%H:%M:%S")

            if health.exists and health.running:
                status_text = "RUNNING"
                sym = console._symbols["running"]
                ip = health.public_ip or "N/A"
                console.status_line(
                    f"{timestamp}  {sym} {status_text:8} {ip}"
                )
            elif health.exists:
                status_text = "STOPPED"
                sym = console._symbols["inactive"]
                console.status_line(
                    f"{timestamp}  {sym} {status_text:8}"
                )
            else:
                sym = console._symbols["warning"]
                console.status_line(
                    f"{timestamp}  {sym} MISSING"
                )

            prev_health = health
            import time
            time.sleep(config.monitoring.interval)

    except KeyboardInterrupt:
        console.print()
        console.success("Monitoring stopped")


def destroy(compute: GCPCompute, config: Config, console: CLIConsole) -> None:
    name = config.cloud.gcp.instance.name

    with console.status(f"Deleting '{name}'..."):
        if compute.delete_instance_by_name(name):
            console.success("Deleted")
        else:
            console.warning(f"Instance '{name}' does not exist")


def proxy_check(compute: GCPCompute, config: Config, console: CLIConsole) -> None:
    name = config.cloud.gcp.instance.name

    instance = compute.get_instance(name)
    if not instance:
        console.warning(f"VM '{name}' does not exist. Run 'provision' first.")
        sys.exit(1)

    health = compute.health(instance)
    if not health.running:
        console.warning(f"VM '{name}' is not running.")
        sys.exit(1)

    if not health.public_ip:
        console.warning(f"VM '{name}' has no public IP.")
        sys.exit(1)

    console.kv("Spot VM", health.public_ip)

    ssh_provisioner = SSHProvisioner(config.ssh)
    if not ssh_provisioner.test(health.public_ip).reachable:
        console.error("SSH is not reachable")
        sys.exit(1)

    tunnel = SSHTunnel(config.ssh, config.tunnel)
    bind_addr = f"{config.tunnel.bind_host}:{config.tunnel.bind_port}"

    try:
        with console.status(f"Starting SOCKS tunnel on {bind_addr}..."):
            with tunnel.connected(health.public_ip) as active_tunnel:
                active_tunnel.wait_until_ready()
                console.success("Tunnel ready")
                console.print()

                with console.status("Checking HTTPS proxy..."):
                    checker = ProxyChecker(config.proxy, config.tunnel)
                    status = checker.check(health.public_ip)

        if status.reachable and status.expected_ip == status.observed_ip:
            console.success("Proxy check passed")
            console.print()
            console.kv("Expected IP", status.expected_ip or "N/A")
            console.kv("Observed IP", status.observed_ip or "N/A")
        else:
            console.error("Proxy check failed")
            console.print()
            console.kv("Expected IP", status.expected_ip or "N/A")
            console.kv("Observed IP", status.observed_ip or "N/A")
            if status.error:
                console.kv("Error", status.error)
            sys.exit(1)

    except TunnelError as e:
        console.error(f"Tunnel error: {e}")
        sys.exit(1)


def _get_routing_status(
    config: Config,
    config_editor: ConfigEditor,
    console: CLIConsole,
    options: RuntimeOptions | None = None,
) -> RoutingStatus:
    """Get current routing status by querying runtime state."""
    allow_sudo = options.allow_sudo if options else True
    router = NftablesRouter(allow_sudo=allow_sudo)
    redsocks = RedsocksManager(config.routing.redsocks, config.tunnel, allow_sudo=allow_sudo)

    try:
        active = router.is_active()
        runtime_users = router.get_runtime_users()
    except PrivilegeUnavailable:
        return RoutingStatus(
            active=False, users=(), ports=config.routing.ports,
            redsocks_listening=False, socks_ready=False, policy=None,
        )
    config_users = list(config.routing.users)
    config_uids = []

    for username in config_users:
        try:
            uid = router._get_uid(username)
            config_uids.append(uid)
        except ValueError:
            pass

    users = []
    for username, uid in runtime_users:
        persistent = username in config_users
        users.append(UserStatus(
            username=username,
            uid=uid,
            persistent=persistent,
        ))

    socks_ready = redsocks.is_listening()
    redsocks_listening = socks_ready
    try:
        policy = router.inspect_policy(
            config.routing.ports,
            config.routing.redsocks.bind_port,
        )
    except PrivilegeUnavailable:
        policy = None

    return RoutingStatus(
        active=active,
        users=tuple(users),
        ports=config.routing.ports,
        redsocks_listening=redsocks_listening,
        socks_ready=socks_ready,
        policy=policy,
    )


def route_show(
    config: Config,
    config_editor: ConfigEditor,
    console: CLIConsole,
    options: RuntimeOptions | None = None,
) -> None:
    """Show routing status."""
    status = _get_routing_status(config, config_editor, console, options)

    policy_healthy = status.policy is None or status.policy.healthy
    if status.active and policy_healthy:
        sym = console._symbols["running"]
        console.print(f"{sym} SpotProxy routing active")
    elif status.active:
        sym = console._symbols["warning"]
        console.print(f"{sym} SpotProxy routing DEGRADED")
    else:
        sym = console._symbols["inactive"]
        console.print(f"{sym} SpotProxy routing inactive")

    console.print()

    if status.users:
        for user in status.users:
            persistent_mark = "persistent" if user.persistent else "ephemeral"
            sym = console._symbols["running"] if user.persistent else console._symbols["operation"]
            console.print(
                f"  {sym} {user.username:12} UID {user.uid:5}  {persistent_mark}"
            )
    else:
        console.print("  [secondary]No users currently routed[/secondary]")

    console.print()

    ports_str = ", ".join(str(p) for p in status.ports)
    console.kv("TCP ports", ports_str)
    redsocks_addr = f"{config.routing.redsocks.bind_host}:{config.routing.redsocks.bind_port}"
    console.kv("Redsocks", redsocks_addr)
    socks_addr = f"{config.tunnel.bind_host}:{config.tunnel.bind_port}"
    console.kv("SOCKS", socks_addr)
    policy = status.policy
    if policy is not None:
        console.print()
        console.print("  Web routing")
        mark = console._symbols["success"] if policy.ipv4_web_proxy else console._symbols["failure"]
        console.print(f"    {mark} IPv4 TCP 80/443  {'proxied via redsocks' if policy.ipv4_web_proxy else 'NOT PROXIED'}")
        mark = console._symbols["success"] if policy.quic_blocked else console._symbols["failure"]
        console.print(f"    {mark} UDP 443          {'blocked (QUIC leak protection)' if policy.quic_blocked else 'NOT BLOCKED'}")
        mark = console._symbols["success"] if policy.ipv6_blocked else console._symbols["failure"]
        console.print(f"    {mark} IPv6             {'blocked (leak protection)' if policy.ipv6_blocked else 'NOT BLOCKED'}")
        console.print(f"    {console._symbols['warning']} DNS              direct/system resolver")
        if policy.missing:
            console.print("  [warning]Routing policy DEGRADED[/warning]")


def route_enable(
    config: Config,
    config_editor: ConfigEditor,
    console: CLIConsole,
    *,
    options: RuntimeOptions | None = None,
) -> None:
    """Enable routing for configured users."""
    from .routing import NftablesError, RedsocksError, SubprocessTimeout

    options = options or RuntimeOptions(verbose=getattr(console, "_verbose", False))
    router = NftablesRouter(allow_sudo=options.allow_sudo)
    redsocks = RedsocksManager(config.routing.redsocks, config.tunnel, allow_sudo=options.allow_sudo)
    compute = GCPCompute(config.cloud.gcp)

    console.info("Validating configuration...")

    uids = []
    for username in config.routing.users:
        try:
            uid = router._get_uid(username)
            uids.append(uid)
            console.detail(f"  {username} -> UID {uid}")
        except ValueError as e:
            console.error(str(e))
            sys.exit(1)

    name = config.cloud.gcp.instance.name
    instance = compute.get_instance(name)
    vm_ip: str | None = None
    if instance:
        health = compute.health(instance)
        if health.running and health.public_ip:
            vm_ip = health.public_ip

    tunnel_healthy = False
    if vm_ip:
        managed = ManagedTunnel(config.ssh, config.tunnel)
        healthy, _ = managed.check()
        if healthy:
            tunnel_healthy = True
            console.success("Managed tunnel is healthy")
        else:
            console.info("Starting managed tunnel...")
            try:
                managed.start(vm_ip, vm_ip)
                console.success("Tunnel started")
                tunnel_healthy = True
            except TunnelError as e:
                console.error(f"Could not start tunnel: {e}")
                sys.exit(1)

    console.info("Checking SOCKS endpoint...")
    if not redsocks.is_listening():
        bind_addr = f"{config.tunnel.bind_host}:{config.tunnel.bind_port}"
        if tunnel_healthy:
            console.error(f"SOCKS not listening on {bind_addr} despite healthy tunnel")
        else:
            console.error(f"SOCKS not listening on {bind_addr}")
            if not vm_ip:
                console.error("VM is not running")
            console.error("Start SOCKS tunnel first with: pyspotproxy tunnel start")
        sys.exit(1)

    console.info("Ensuring system redsocks.service...")
    try:
        configuration = redsocks.inspect_configuration()
        if not configuration.matches:
            console.error(f"Redsocks configuration mismatch in {configuration.path}")
            for key, (expected, configured) in configuration.mismatches.items():
                console.detail(f"  {key}: expected {expected}, configured {configured}")
            console.print("[secondary]Run: pyspotproxy doctor fix[/secondary]")
            sys.exit(1)
        redsocks.ensure_service()
    except RedsocksError as e:
        console.error("Could not ensure redsocks.service")
        for line in str(e).split("\n"):
            console.print(f"  {line}")
        sys.exit(1)

    if not redsocks.is_healthy():
        console.error("Redsocks service is not healthy")
        sys.exit(1)
    console.success("Redsocks listening")

    console.info("Configuring nftables...")
    try:
        router.enable(uids, list(config.routing.ports), config.routing.redsocks.bind_port)
    except SubprocessTimeout as e:
        console.error("Failed to configure nftables")
        console.error(str(e))
        sys.exit(1)
    except NftablesError as e:
        console.error("Failed to configure nftables")
        for line in str(e).split("\n"):
            console.print(f"  {line}")
        sys.exit(1)

    policy = router.inspect_policy(config.routing.ports, config.routing.redsocks.bind_port)
    if not policy.healthy:
        console.error("Routing policy verification failed")
        for missing in policy.missing:
            console.detail(f"  Missing: {missing}")
        sys.exit(1)
    console.success("IPv4 proxy, QUIC, and IPv6 leak-protection rules verified")

    if vm_ip and tunnel_healthy:
        for username in config.routing.users:
            probe = TransparentPathProbe(allow_sudo=options.allow_sudo).probe(
                username,
                config.proxy.check_url,
                vm_ip,
                timeout=min(config.proxy.check_timeout, 10),
            )
            if not probe.success:
                if probe.classification == "INSUFFICIENT_PRIVILEGE":
                    console.warning(f"Transparent routing not verified for {username}")
                    console.detail("  Reason   insufficient privilege")
                    console.detail("  Hint     rerun with --sudo")
                    continue
                console.error(f"Transparent routing verification failed for {username}: {probe.classification}")
                if probe.error:
                    console.detail(f"  {probe.error}")
                sys.exit(1)
            console.success(f"Transparent proxy verified for {username} (exit IP {probe.observed_ip})")

    console.success("Routing enabled")
    console.print()
    route_show(config, config_editor, console, options)


def route_disable(
    config: Config,
    config_editor: ConfigEditor,
    console: CLIConsole,
    *,
    options: RuntimeOptions | None = None,
) -> None:
    """Disable routing.
    
    Removes nftables rules but leaves systemd-managed redsocks running.
    Does NOT modify persistent config or affect unrelated processes.
    Idempotent - safe to run when routing is already disabled.
    """
    options = options or RuntimeOptions(verbose=getattr(console, "_verbose", False))
    router = NftablesRouter(allow_sudo=options.allow_sudo)
    if not router.is_active() and not router.inspect_policy(
        config.routing.ports, config.routing.redsocks.bind_port
    ).active:
        console.print()
        sym = console._symbols["inactive"]
        console.print(f"{sym} SpotProxy routing already disabled")
        console.print()
        return

    if router.is_active():
        console.info("Removing nftables routing...")
        router.disable()
        console.success("Routing rules removed")
    else:
        console.info("No routing rules to remove")

    console.print()
    sym = console._symbols["inactive"]
    console.print(f"{sym} SpotProxy routing disabled")


def route_add(
    usernames: list[str],
    ephemeral: bool,
    config: Config,
    config_editor: ConfigEditor,
    console: CLIConsole,
    *,
    options: RuntimeOptions | None = None,
) -> None:
    """Add users to routing.
    
    Persistent mode: Add to config always, add to nftables only if active.
    Ephemeral mode: Add to nftables only (fail if not active), never persist.
    """
    from .routing import NftablesError, SubprocessTimeout

    options = options or RuntimeOptions(verbose=getattr(console, "_verbose", False))
    router = NftablesRouter(allow_sudo=options.allow_sudo)
    routing_active = router.is_active()

    console.info("Validating users...")
    for username in usernames:
        try:
            uid = router._get_uid(username)
            console.detail(f"  {username} -> UID {uid}")
        except ValueError as e:
            console.error(str(e))
            sys.exit(1)

    if not ephemeral:
        console.info("Updating persistent configuration...")
        for username in usernames:
            if config_editor.add_routing_user(username):
                console.success(f"Added {username} to config")
            else:
                console.detail(f"  {username} already in config")

    if routing_active:
        console.info("Adding to runtime routing...")
        for username in usernames:
            try:
                uid = router.add_user(username, ephemeral=ephemeral)
                console.success(f"Added {username} (UID {uid})")
            except SubprocessTimeout as e:
                console.error(str(e))
                sys.exit(1)
            except NftablesError as e:
                console.error(str(e))
                sys.exit(1)
    elif ephemeral:
        console.error("Routing is not active")
        console.error("Ephemeral users require an active routing session. Run: pyspotproxy route enable")
        sys.exit(1)

    console.print()
    route_show(config, config_editor, console, options)


def route_remove(
    usernames: list[str],
    ephemeral: bool,
    config: Config,
    config_editor: ConfigEditor,
    console: CLIConsole,
    *,
    options: RuntimeOptions | None = None,
) -> None:
    """Remove users from routing."""
    options = options or RuntimeOptions(verbose=getattr(console, "_verbose", False))
    router = NftablesRouter(allow_sudo=options.allow_sudo)

    console.info("Removing from runtime routing...")
    for username in usernames:
        try:
            uid = router.remove_user(username)
            console.success(f"Removed {username} (UID {uid})")
        except ValueError as e:
            console.error(str(e))
            sys.exit(1)

    if not ephemeral:
        console.info("Updating persistent configuration...")
        for username in usernames:
            if config_editor.remove_routing_user(username):
                console.success(f"Removed {username} from config")
            else:
                console.detail(f"  {username} not in config")

    console.print()
    route_show(config, config_editor, console, options)


def _create_doctor_context(
    config: Config,
    vm_public_ip: str | None = None,
    *,
    vm_name: str | None = None,
    vm_instance_id: str | None = None,
    vm_previous_instance_id: str | None = None,
    vm_identity_status: str = "UNKNOWN",
    verbose: bool = False,
    allow_sudo: bool = False,
) -> CheckContext:
    """Create the doctor check context from config."""
    router = NftablesRouter(allow_sudo=allow_sudo)
    try:
        routing_active = router.is_active()
    except PrivilegeUnavailable:
        routing_active = False
    return CheckContext(
        ssh_private_key=config.ssh.private_key,
        ssh_public_key=config.ssh.public_key,
        tunnel_bind_host=config.tunnel.bind_host,
        tunnel_bind_port=config.tunnel.bind_port,
        redsocks_bind_host=config.routing.redsocks.bind_host,
        redsocks_bind_port=config.routing.redsocks.bind_port,
        routing_users=config.routing.users,
        routing_ports=config.routing.ports,
        redsocks_config_path="/etc/redsocks.conf",
        vm_public_ip=vm_public_ip,
        vm_name=vm_name,
        vm_instance_id=vm_instance_id,
        vm_previous_instance_id=vm_previous_instance_id,
        vm_identity_status=vm_identity_status,
        verbose=verbose,
        ssh_username=config.ssh.username,
        ssh_port=config.ssh.port,
        supervisor_running=is_supervisor_running(),
        routing_active=routing_active,
        proxy_check_url=config.proxy.check_url,
        proxy_check_timeout=config.proxy.check_timeout,
        allow_sudo=allow_sudo,
    )


def _render_report(report: DoctorReport, console: CLIConsole) -> None:
    """Render a doctor report using the CLI console."""
    categories: dict[str, list[tuple[str, str, DoctorCheckStatus, tuple[str, ...]]]] = {}

    for check in report.checks:
        if check.category not in categories:
            categories[check.category] = []
        categories[check.category].append((check.name, check.message, check.status, check.details))

    for category, checks in categories.items():
        console.print()
        console.print(f"[bold]{category}[/bold]")
        for name, message, status, details in checks:
            if status == DoctorCheckStatus.INFO:
                sym = console._symbols["inactive"]
                console.print(f"  {sym} {name}   {message}")
            elif status == DoctorCheckStatus.OK:
                sym = console._symbols["success"]
                console.print(f"  {sym} {name}   {message}")
            elif status == DoctorCheckStatus.WARNING:
                sym = console._symbols["warning"]
                console.print(f"  {sym} {name}   {message}")
            else:
                sym = console._symbols["failure"]
                console.print(f"  {sym} {name}   {message}")
            if details:
                for detail in details:
                    console.print(f"    {detail}")


def _host_key_repair_from_report(report: DoctorReport) -> HostKeyRepairDecision | None:
    for check in report.checks:
        decision = getattr(check, "repair_decision", None)
        if isinstance(decision, HostKeyRepairDecision) and decision.required:
            return decision
    return None


def _get_vm_public_ip(compute: GCPCompute, config: Config) -> str | None:
    """Get the VM public IP if the VM is running."""
    name = config.cloud.gcp.instance.name
    try:
        instance = compute.get_instance(name)
        if not instance:
            return None
        health = compute.health(instance)
        if health.running and health.public_ip:
            return health.public_ip
    except Exception:
        pass
    return None


def _get_doctor_vm_state(
    compute: GCPCompute,
    config: Config,
) -> tuple[object | None, str | None, str | None, str]:
    try:
        instance = compute.get_instance(config.cloud.gcp.instance.name)
        health = compute.health(instance)
    except Exception as exc:
        logging.getLogger("pyspotproxy").debug("VM diagnosis unavailable: %s", exc)
        return None, None, None, "UNKNOWN"
    public_ip = health.public_ip if health.running else None
    tracked_identity = load_vm_identity() or {}
    current_identity = instance.instance_id if instance else None
    if current_identity and tracked_identity.get("instance_id") == current_identity:
        identity_status = "UNCHANGED"
    elif current_identity:
        identity_status = "REPLACED" if tracked_identity.get("instance_id") else "NEW"
    else:
        identity_status = "UNKNOWN"
    return instance, public_ip, tracked_identity.get("instance_id"), identity_status


def doctor_diagnose(config: Config, console: CLIConsole, *, options: RuntimeOptions | None = None) -> None:
    """Run doctor diagnostics."""
    options = options or RuntimeOptions(verbose=getattr(console, "_verbose", False))
    compute = GCPCompute(config.cloud.gcp)
    instance, vm_public_ip, previous_identity, identity_status = _get_doctor_vm_state(compute, config)
    current_identity = instance.instance_id if instance else None
    ctx = _create_doctor_context(
        config,
        vm_public_ip,
        vm_name=config.cloud.gcp.instance.name,
        vm_instance_id=current_identity,
        vm_previous_instance_id=previous_identity,
        vm_identity_status=identity_status,
        verbose=getattr(console, "_verbose", False),
        allow_sudo=options.allow_sudo,
    )
    doctor = Doctor(ctx)

    with console.status("Diagnosing..."):
        report = doctor.diagnose()

    console.print()
    console.print(f"[bold]pyspotproxy doctor[/bold]")
    _render_report(report, console)

    console.print()
    console.print(f"[bold]Result[/bold]")
    stopped = bool(
        report.infos
        and any("stopped" in check.message for check in report.infos)
        and not report.errors
    )
    if report.errors:
        console.error(f"{len(report.errors)} problem(s) found")
    elif stopped:
        console.info("SpotProxy stopped")
    else:
        console.success("All checks passed")
    if report.warnings:
        console.warning(f"{len(report.warnings)} warning(s)")
    if report.errors or report.warnings:
        console.print()
        if report.fixable_issues or report.fixable_warnings:
            console.print("[secondary]Run: pyspotproxy doctor fix[/secondary]")


def doctor_fix(config: Config, console: CLIConsole, *, options: RuntimeOptions | None = None) -> None:
    """Repair environmental/operational issues.

    Doctor fix handles:
    - Missing packages (redsocks, nftables, openssh-client)
    - System redsocks configuration and service state
    - Stale pyspotproxy runtime state

    For full service lifecycle, use: pyspotproxy start
    """
    from .reconcile import ReconciliationError, Reconciler

    options = options or RuntimeOptions(verbose=getattr(console, "_verbose", False))
    compute = GCPCompute(config.cloud.gcp)
    instance, vm_public_ip, previous_identity, identity_status = _get_doctor_vm_state(compute, config)
    current_identity = instance.instance_id if instance else None
    ctx = _create_doctor_context(
        config,
        vm_public_ip,
        vm_name=config.cloud.gcp.instance.name,
        vm_instance_id=current_identity,
        vm_previous_instance_id=previous_identity,
        vm_identity_status=identity_status,
        verbose=getattr(console, "_verbose", False),
        allow_sudo=options.allow_sudo,
    )
    doctor = Doctor(ctx)

    console.print()
    console.operation("Diagnosing...")
    report = doctor.diagnose()

    fixable_errors = report.fixable_issues
    fixable_warnings = report.fixable_warnings
    manual_issues = report.manual_issues
    has_fixable = fixable_errors or fixable_warnings

    if report.healthy and not has_fixable:
        console.success("No repairs needed")
        return

    if not has_fixable:
        console.print()
        console.print(f"[bold]pyspotproxy doctor[/bold]")
        _render_report(report, console)
        console.print()
        console.error("No automatic repairs available")
        console.print()
        console.print("[secondary]Issues requiring manual intervention:[/secondary]")
        for check in manual_issues:
            console.print(f"  - {check.name}: {check.message}")
        sys.exit(1)

    missing = doctor.get_missing_packages()
    if missing:
        console.print()
        console.operation("Installing packages...")
        for pkg in missing:
            console.detail(f"  {pkg}")

        final_report, install_result, service_actions = doctor.fix()

        if install_result and install_result.success:
            console.success("Packages installed successfully")
        elif install_result:
            console.error("Package installation failed")
            console.print()
            console.print(f"[secondary]stdout:[/secondary] {install_result.stdout[:200]}")
            console.print(f"[secondary]stderr:[/secondary] {install_result.stderr[:200]}")
            sys.exit(1)
    else:
        final_report, _, service_actions = doctor.fix()
        for action in service_actions:
            console.success(action)

    repair_decision = _host_key_repair_from_report(report)
    if repair_decision is not None:
        console.print()
        console.operation("Repairing SSH host identity...")
        try:
            provisioner = SSHProvisioner(config.ssh)
            console.debug(
                f"Host-key repair decision={repair_decision.reason.value} "
                f"host={repair_decision.host} "
                f"previous_instance_id={repair_decision.previous_instance_id or '<none>'} "
                f"current_instance_id={repair_decision.current_instance_id or '<none>'}"
            )
            provisioner.host_keys.repair(repair_decision)
            console.success("Removed stale known_hosts entry")
            probe = provisioner.test(repair_decision.host)
            if not probe.ready:
                raise SSHReadinessError(
                    f"SSH host identity refresh did not produce READY: {probe.classification.value}"
                )
            save_vm_identity(
                str(repair_decision.current_instance_id),
                repair_decision.host,
            )
            console.success("SSH host identity refreshed")
            console.debug("SSH host identity repair successful")
        except (HostKeyError, SSHReadinessError, SSHTimeoutError) as exc:
            console.error(f"SSH host identity repair failed: {exc}")
            sys.exit(1)

    compute = GCPCompute(config.cloud.gcp)
    vm_public_ip = _get_vm_public_ip(compute, config)
    if vm_public_ip:
        console.print()
        console.operation("Verifying service path...")
        try:
            reconciler = Reconciler(config, verbose=options.verbose, allow_sudo=options.allow_sudo)
            result = reconciler.reconcile_full(enable_routing=True)
            if result.success:
                console.success("Service path operational")
            else:
                console.warning(f"Service path degraded: {result.message}")
        except ReconciliationError as e:
            console.warning(f"Service path repair failed: {e}")
            console.print("[secondary]Run: pyspotproxy start[/secondary]")

    console.print()
    console.operation("Verifying...")
    console.print()
    final_report = doctor.diagnose()
    console.print(f"[bold]pyspotproxy doctor[/bold]")
    _render_report(final_report, console)

    console.print()
    if final_report.healthy:
        console.success("SpotProxy prerequisites are healthy")
    else:
        console.warning("Some issues remain")
        for check in final_report.manual_issues:
            console.print(f"  - {check.name}: {check.message}")
        sys.exit(1)


def parse_args() -> argparse.Namespace:
    style, monochrome = _preparse_presentation_args()

    parser = SpotProxyArgumentParser(
        style=style,
        monochrome=monochrome,
        description="SpotProxy development tools",
    )

    parser.add_argument(
        "--config",
        default="config.toml",
        help="Configuration file (default: config.toml)",
    )

    parser.add_argument(
        "--cli-style",
        choices=["unicode", "ascii"],
        default=None,
        help="Output style (default: unicode)",
    )

    parser.add_argument(
        "--monochrome",
        action="store_true",
        help="Disable colors",
    )

    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Show detailed diagnostics and enable debug logging",
    )
    parser.add_argument(
        "--sudo",
        action="store_true",
        help="Allow narrowly scoped non-interactive sudo operations",
    )

    subparsers = parser.add_subparsers(
        dest="command",
        required=False,
    )

    subparsers.add_parser(
        "provision",
        help="Provision the configured Spot VM",
    )

    subparsers.add_parser(
        "reprovision",
        help="Replace the Spot VM and restore operational service",
    )

    subparsers.add_parser(
        "vm-status",
        help="Show Spot VM status (low-level)",
    )

    start_parser = subparsers.add_parser(
        "start",
        help="Start SpotProxy and continuously maintain service",
    )
    start_parser.add_argument(
        "--foreground",
        action="store_true",
        help="Run supervisor in foreground (for systemd/containers)",
    )

    subparsers.add_parser(
        "stop",
        help="Stop SpotProxy and destroy the Spot VM",
    )

    subparsers.add_parser(
        "status",
        help="Show SpotProxy operational status",
    )

    subparsers.add_parser(
        "monitor",
        help="Continuously monitor the Spot VM",
    )

    subparsers.add_parser(
        "destroy",
        help="Destroy the Spot VM",
    )

    subparsers.add_parser(
        "proxy-check",
        help="Check proxy connectivity through the Spot VM",
    )

    tunnel_parser = subparsers.add_parser(
        "tunnel",
        help="Manage the persistent SOCKS tunnel",
    )
    tunnel_subparsers = tunnel_parser.add_subparsers(
        dest="tunnel_command",
        required=False,
    )
    tunnel_subparsers.add_parser(
        "status",
        help="Show tunnel status (read-only)",
    )
    tunnel_subparsers.add_parser(
        "check",
        help="Test existing tunnel health",
    )
    tunnel_subparsers.add_parser(
        "start",
        help="Start a persistent tunnel",
    )
    tunnel_subparsers.add_parser(
        "stop",
        help="Stop the persistent tunnel",
    )
    tunnel_subparsers.add_parser(
        "restart",
        help="Restart the tunnel to current VM",
    )

    route_parser = subparsers.add_parser(
        "route",
        help="Manage transparent routing (show status)",
    )

    route_subparsers = route_parser.add_subparsers(
        dest="route_command",
        required=False,
    )

    route_subparsers.add_parser(
        "enable",
        help="Enable routing for configured users",
    )

    route_subparsers.add_parser(
        "disable",
        help="Disable routing",
    )

    route_subparsers.add_parser(
        "status",
        help="Show routing state",
    )

    route_add_parser = route_subparsers.add_parser(
        "add",
        help="Add users to routing",
    )
    route_add_parser.add_argument(
        "users",
        nargs="+",
        help="Username(s) to add",
    )
    route_add_parser.add_argument(
        "--ephemeral",
        action="store_true",
        help="Do not persist to config",
    )

    route_remove_parser = route_subparsers.add_parser(
        "remove",
        help="Remove users from routing",
    )
    route_remove_parser.add_argument(
        "users",
        nargs="+",
        help="Username(s) to remove",
    )
    route_remove_parser.add_argument(
        "--ephemeral",
        action="store_true",
        help="Do not modify config",
    )

    doctor_parser = subparsers.add_parser(
        "doctor",
        help="Diagnose and repair SpotProxy prerequisites",
    )
    doctor_subparsers = doctor_parser.add_subparsers(
        dest="doctor_command",
        required=False,
    )
    doctor_subparsers.add_parser(
        "diagnose",
        help="Run diagnostics (read-only)",
    )
    doctor_subparsers.add_parser(
        "fix",
        help="Repair fixable issues",
    )

    help_parser = subparsers.add_parser(
        "help",
        help="Show help for commands",
    )
    help_subparsers = help_parser.add_subparsers(
        dest="help_command",
        required=False,
    )

    help_route_parser = help_subparsers.add_parser(
        "route",
        help="Show route help",
    )
    help_route_subparsers = help_route_parser.add_subparsers(
        dest="help_route_command",
        required=False,
    )
    help_route_subparsers.add_parser("enable", help="Show route enable help")
    help_route_subparsers.add_parser("disable", help="Show route disable help")
    help_route_subparsers.add_parser("status", help="Show route status help")
    help_route_subparsers.add_parser("add", help="Show route add help")
    help_route_subparsers.add_parser("remove", help="Show route remove help")

    help_doctor_parser = help_subparsers.add_parser(
        "doctor",
        help="Show doctor help",
    )
    help_doctor_subparsers = help_doctor_parser.add_subparsers(
        dest="help_doctor_command",
        required=False,
    )
    help_doctor_subparsers.add_parser("diagnose", help="Show doctor diagnose help")
    help_doctor_subparsers.add_parser("fix", help="Show doctor fix help")

    help_tunnel_parser = help_subparsers.add_parser(
        "tunnel",
        help="Show tunnel help",
    )
    help_tunnel_subparsers = help_tunnel_parser.add_subparsers(
        dest="help_tunnel_command",
        required=False,
    )
    help_tunnel_subparsers.add_parser("status", help="Show tunnel status help")
    help_tunnel_subparsers.add_parser("check", help="Show tunnel check help")
    help_tunnel_subparsers.add_parser("start", help="Show tunnel start help")
    help_tunnel_subparsers.add_parser("stop", help="Show tunnel stop help")
    help_tunnel_subparsers.add_parser("restart", help="Show tunnel restart help")

    help_subparsers.add_parser("start", help="Show start help")
    help_subparsers.add_parser("reprovision", help="Show reprovision help")
    help_subparsers.add_parser("stop", help="Show stop help")
    help_subparsers.add_parser("status", help="Show status help")

    return parser.parse_args()


def main() -> None:
    from . import __version__
    from .cli.parser import _preparse_presentation_args, print_version
    from .cli.help import show_help

    if "--version" in sys.argv:
        print_version(__version__)
        sys.exit(0)

    args = parse_args()

    if args.command is None:
        style, monochrome = _preparse_presentation_args()
        show_help([], style=style, monochrome=monochrome)
        sys.exit(0)

    configure_logging(args.verbose)
    options = RuntimeOptions(verbose=args.verbose, allow_sudo=args.sudo)
    log = logging.getLogger("pyspotproxy")
    log.debug("Loading configuration: %s", args.config)
    config = Config.from_file(args.config)
    log.debug("Validating configuration")
    log.debug(
        "CONFIG instance=%s project=%s zone=%s users=%s ports=%s tunnel=%s:%s redsocks=%s:%s interval=%ss ssh_user=%s ssh_port=%s key=%s",
        config.cloud.gcp.instance.name,
        config.cloud.gcp.project,
        config.cloud.gcp.zone,
        list(config.routing.users),
        list(config.routing.ports),
        config.tunnel.bind_host,
        config.tunnel.bind_port,
        config.routing.redsocks.bind_host,
        config.routing.redsocks.bind_port,
        config.monitoring.interval,
        config.ssh.username,
        config.ssh.port,
        config.ssh.private_key,
    )
    log_process_context(
        log,
        foreground=getattr(args, "foreground", False),
        runtime_path=get_runtime_paths().base_dir,
        log_path=get_log_path(),
    )

    cli_style = args.cli_style or config.cli.style
    monochrome = args.monochrome or config.cli.monochrome
    animations = config.cli.animations

    console = CLIConsole(
        style=cli_style,
        monochrome=monochrome,
        animations=animations,
        verbose=options.verbose,
    )

    if options.allow_sudo:
        try:
            PrivilegedRunner(allow_sudo=True).preflight()
            console.debug("Privilege mode allow_sudo=True capability=AVAILABLE")
        except PrivilegeUnavailable as exc:
            console.error(f"Non-interactive sudo unavailable: {exc}")
            sys.exit(1)

    compute = GCPCompute(config.cloud.gcp)
    config_editor = ConfigEditor(args.config)

    match args.command:
        case "provision":
            provision(compute, config, console, allow_sudo=options.allow_sudo)

        case "reprovision":
            reprovision(config, console, verbose=options.verbose, allow_sudo=options.allow_sudo)

        case "vm-status":
            vm_status(compute, config, console)

        case "status":
            service_status(config, console, allow_sudo=options.allow_sudo)

        case "start":
            service_start(config, console, foreground=args.foreground, verbose=args.verbose, allow_sudo=options.allow_sudo)

        case "stop":
            service_stop(config, console, allow_sudo=options.allow_sudo)

        case "monitor":
            monitor(compute, config, console)

        case "destroy":
            destroy(compute, config, console)

        case "proxy-check":
            proxy_check(compute, config, console)

        case "tunnel":
            if args.tunnel_command is None:
                tunnel_status(compute, config, console)
            else:
                match args.tunnel_command:
                    case "status":
                        tunnel_status(compute, config, console)
                    case "check":
                        tunnel_check(compute, config, console)
                    case "start":
                        tunnel_start(compute, config, console)
                    case "stop":
                        tunnel_stop(compute, config, console)
                    case "restart":
                        tunnel_restart(compute, config, console)

        case "help":
            if args.help_command is None:
                show_help([], style=cli_style, monochrome=monochrome)
            elif args.help_command == "route":
                if args.help_route_command is None:
                    show_help(["route"], style=cli_style, monochrome=monochrome)
                else:
                    show_help(["route", args.help_route_command], style=cli_style, monochrome=monochrome)
            elif args.help_command == "doctor":
                if args.help_doctor_command is None:
                    show_help(["doctor"], style=cli_style, monochrome=monochrome)
                else:
                    show_help(["doctor", args.help_doctor_command], style=cli_style, monochrome=monochrome)
            elif args.help_command == "tunnel":
                if args.help_tunnel_command is None:
                    show_help(["tunnel"], style=cli_style, monochrome=monochrome)
                else:
                    show_help(["tunnel", args.help_tunnel_command], style=cli_style, monochrome=monochrome)
            elif args.help_command in ("start", "stop", "status", "reprovision"):
                show_help([args.help_command], style=cli_style, monochrome=monochrome)
            else:
                show_help([args.help_command], style=cli_style, monochrome=monochrome)
            sys.exit(0)

        case "route":
            if args.route_command is None:
                route_show(config, config_editor, console, options)
            else:
                match args.route_command:
                    case "enable":
                        route_enable(config, config_editor, console, options=options)

                    case "disable":
                        route_disable(config, config_editor, console, options=options)

                    case "status":
                        route_show(config, config_editor, console, options=options)

                    case "add":
                        route_add(
                            args.users,
                            args.ephemeral,
                            config,
                            config_editor,
                            console,
                            options=options,
                        )

                    case "remove":
                        route_remove(
                            args.users,
                            args.ephemeral,
                            config,
                            config_editor,
                            console,
                            options=options,
                        )

        case "doctor":
            if args.doctor_command is None or args.doctor_command == "diagnose":
                doctor_diagnose(config, console, options=options)
            elif args.doctor_command == "fix":
                doctor_fix(config, console, options=options)


if __name__ == "__main__":
    main()
