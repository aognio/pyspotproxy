"""SpotProxy Reconciler — reusable convergence logic.

The Reconciler knows how to converge the system toward an operational SpotProxy
state. It is used by:
    - pyspotproxy start (initial reconciliation)
    - Supervisor loop (continuous reconciliation)
    - doctor fix (partial reconciliation)

It does NOT belong to Doctor and is NOT the primary lifecycle manager.
"""

import logging
import time
from dataclasses import dataclass, field

from .cloud.gcp import GCPCompute
from .config import Config
from .proxy import ProxyChecker
from .proxy.checker import ProxyStatus
from .routing import NftablesRouter, RedsocksManager
from .routing.nftables import NftablesError, SubprocessTimeout
from .routing.redsocks import RedsocksError
from .runtime import (
    ComponentState,
    OperationalState,
    RedsocksComponentState,
    RoutingComponentState,
    SystemState,
    TunnelComponentState,
    VmState,
    load_vm_identity,
    save_vm_identity,
)
from .ssh import SSHProvisioner
from .tunnel.ssh import ManagedTunnel, TunnelError


_logger = logging.getLogger(__name__)


class ReconciliationError(Exception):
    """Raised when reconciliation fails at a critical step."""
    pass


class ProxyPathError(ReconciliationError):
    """Raised when the proxy path cannot be verified."""
    pass


REPROVISION_DELETE_WAIT_SECONDS = 120
REPROVISION_DELETE_POLL_SECONDS = 1


@dataclass
class ReconciliationResult:
    """Result of a reconciliation step."""
    success: bool
    message: str
    state: SystemState | None = None
    changed: int = 0
    components: dict[str, str] = field(default_factory=dict)
    elapsed: float | None = None


class Reconciler:
    """Reusable convergence logic for SpotProxy.

    Brings the system toward an operational state by ensuring:
    - Spot VM exists and is running
    - Persistent SSH SOCKS tunnel is established
    - Proxy path is verified (exit IP matches VM IP)
    - redsocks is running
    - nftables routing is configured
    - Configured users are in the routing set

    The Reconciler is stateless — it reads current state and converges toward
    desired state. It does not maintain loop state; that belongs to Supervisor.
    """

    def __init__(self, config: Config, verbose: bool = False, allow_sudo: bool = True) -> None:
        self._config = config
        self._verbose = verbose
        self._compute = GCPCompute(config.cloud.gcp)
        self._ssh_provisioner = SSHProvisioner(config.ssh)
        self._managed_tunnel = ManagedTunnel(config.ssh, config.tunnel)
        self._redsocks = RedsocksManager(config.routing.redsocks, config.tunnel, allow_sudo=allow_sudo)
        self._router = NftablesRouter(allow_sudo=allow_sudo)

    def inspect(self) -> SystemState:
        """Take a snapshot of the current system state.

        This is the observation step — it never modifies anything.
        """
        _logger.debug("Inspecting current SpotProxy system state")
        vm_state = self._inspect_vm()
        tunnel_state = self._inspect_tunnel(vm_state)
        redsocks_state = self._inspect_redsocks()
        routing_state = self._inspect_routing()

        supervisor_pid = self._read_supervisor_pid()
        supervisor_running = self._is_supervisor_alive(supervisor_pid)
        operational = self._compute_operational_state(
            vm_state, tunnel_state, redsocks_state, routing_state
        )
        if operational == OperationalState.HEALTHY and not supervisor_running:
            operational = OperationalState.DEGRADED

        _logger.debug(
            "Inspection complete operational=%s supervisor_running=%s vm=%s tunnel=%s redsocks=%s routing=%s",
            operational.value,
            supervisor_running,
            vm_state.state.value,
            tunnel_state.state.value,
            redsocks_state.state.value,
            routing_state.state.value,
        )

        return SystemState(
            operational=operational,
            supervisor_pid=supervisor_pid,
            supervisor_running=supervisor_running,
            vm=vm_state,
            tunnel=tunnel_state,
            redsocks=redsocks_state,
            routing=routing_state,
        )

    def _inspect_vm(self) -> VmState:
        """Inspect Spot VM state."""
        self._progress("CHECKING_VM")
        name = self._config.cloud.gcp.instance.name
        _logger.debug("VM inspection started name=%s", name)
        try:
            instance = self._compute.get_instance(name)
            if not instance:
                return VmState(state=ComponentState.MISSING)
            health = self._compute.health(instance)
            if not health.exists:
                return VmState(state=ComponentState.MISSING)
            return VmState(
                exists=True,
                running=health.running,
                public_ip=health.public_ip,
                state=ComponentState.HEALTHY if health.running else ComponentState.FAILED,
            )
        except Exception as exc:
            _logger.debug("VM inspection failed: %s", exc)
            return VmState(state=ComponentState.FAILED)

    def _inspect_tunnel(self, vm_state: VmState) -> TunnelComponentState:
        """Inspect SOCKS tunnel state."""
        _logger.debug(
            "Tunnel inspection endpoint=%s:%s",
            self._config.tunnel.bind_host,
            self._config.tunnel.bind_port,
        )
        info = self._managed_tunnel.status()
        _logger.debug(
            "Tunnel inspection running=%s owned=%s pid=%s target_ip=%s process=%s",
            info.running,
            info.owned_by_spotproxy,
            info.pid,
            info.target_ip,
            info.process_info or "<unknown>",
        )
        if not info.running:
            return TunnelComponentState(state=ComponentState.MISSING)
        healthy = info.owned_by_spotproxy
        stale = (
            vm_state.public_ip is not None
            and info.target_ip is not None
            and info.target_ip != vm_state.public_ip
        )
        if stale:
            return TunnelComponentState(
                running=True,
                owned_by_spotproxy=info.owned_by_spotproxy,
                pid=info.pid,
                target_ip=info.target_ip,
                healthy=False,
                state=ComponentState.DEGRADED,
            )
        return TunnelComponentState(
            running=info.running,
            owned_by_spotproxy=info.owned_by_spotproxy,
            pid=info.pid,
            target_ip=info.target_ip,
            healthy=healthy,
            state=ComponentState.HEALTHY if healthy else ComponentState.FAILED,
        )

    def _inspect_redsocks(self) -> RedsocksComponentState:
        """Inspect redsocks state."""
        _logger.debug(
            "Redsocks inspection endpoint=%s:%s",
            self._config.routing.redsocks.bind_host,
            self._config.routing.redsocks.bind_port,
        )
        listening = self._redsocks.is_listening()
        healthy = listening and self._redsocks.is_healthy()
        return RedsocksComponentState(
            running=listening,
            listening=listening,
            state=(
                ComponentState.HEALTHY
                if healthy
                else ComponentState.DEGRADED if listening else ComponentState.MISSING
            ),
        )

    def _inspect_routing(self) -> RoutingComponentState:
        """Inspect nftables routing state."""
        _logger.debug("Routing inspection started")
        active = self._router.is_active()
        if not active:
            return RoutingComponentState(state=ComponentState.MISSING)
        runtime_users = self._router.get_runtime_uids()
        config_uids = []
        for username in self._config.routing.users:
            try:
                uid = self._router._get_uid(username)
                config_uids.append(uid)
                _logger.debug("Configured user resolved username=%s uid=%s", username, uid)
            except ValueError:
                _logger.debug("Configured user could not be resolved username=%s", username)
                pass
        policy = self._router.inspect_policy(
            self._config.routing.ports,
            self._config.routing.redsocks.bind_port,
        )
        return RoutingComponentState(
            active=active,
            users_configured=len(config_uids),
            users_runtime=len(runtime_users),
            state=ComponentState.HEALTHY if policy.healthy else ComponentState.DEGRADED,
        )

    def _compute_operational_state(
        self,
        vm: VmState,
        tunnel: TunnelComponentState,
        redsocks: RedsocksComponentState,
        routing: RoutingComponentState,
    ) -> OperationalState:
        """Determine overall operational state."""
        if not vm.exists or not vm.running:
            return OperationalState.STOPPED
        if tunnel.healthy and redsocks.listening and routing.active and routing.state == ComponentState.HEALTHY:
            return OperationalState.HEALTHY
        return OperationalState.DEGRADED

    def reconcile_vm(self) -> ReconciliationResult:
        """Ensure the Spot VM exists, is running, and SSH is reachable.

        If the VM is missing, provisions it.
        If the VM was preempted (has a new IP), detects this condition.
        """
        name = self._config.cloud.gcp.instance.name
        self._progress("CHECKING_VM")
        previous_identity = (load_vm_identity() or {}).get("instance_id")
        instance = self._compute.get_instance(name)
        provisioned = instance is None

        if not instance:
            _logger.info("VM does not exist, provisioning...")
            _logger.debug("VM decision: provision missing instance name=%s", name)
            self._progress("PROVISIONING_VM")
            public_key = self._config.ssh.public_key.read_text().strip()
            instance = self._compute.create_instance(
                ssh_username=self._config.ssh.username,
                ssh_public_key=public_key,
            )

        health = self._compute.health(instance)

        if not health.running:
            _logger.info("VM is stopped, starting...")
            _logger.debug("VM decision: start existing stopped instance name=%s", name)
            self._progress("WAITING_FOR_VM")
            self._compute.start_instance(instance)
            health = self._compute.health_by_instance_name(name)

        if not health.public_ip:
            raise ReconciliationError("VM has no public IP after provisioning")

        current_identity = getattr(instance, "instance_id", None)
        if not isinstance(current_identity, (str, int)):
            current_identity = None
        elif not isinstance(current_identity, str):
            current_identity = str(current_identity)
        replacement = provisioned or bool(
            previous_identity and current_identity and previous_identity != current_identity
        )
        _logger.debug(
            "VM identity current=%s previous=%s replacement=%s public_ip=%s",
            current_identity or "<unavailable>", previous_identity or "<none>",
            replacement, health.public_ip,
        )
        self._progress("PREPARING_SSH")
        try:
            self._ssh_provisioner.prepare_for_vm(
                health.public_ip,
                replacement=replacement,
                previous_identity=previous_identity,
                current_identity=current_identity,
            )
        except Exception as exc:
            raise ReconciliationError(f"known_hosts reconciliation failed: {exc}") from exc

        try:
            ssh_status = self._ssh_provisioner.test(health.public_ip)
            ssh_ready = getattr(ssh_status, "ready", None)
            if ssh_ready is None:
                ssh_ready = ssh_status.reachable
            if not ssh_ready:
                self._progress("WAITING_FOR_SSH")
                _logger.info("Waiting for SSH readiness...")
                self._ssh_provisioner.wait_until_ready(health.public_ip)
            else:
                _logger.debug("SSH ready; no wait required")
        except Exception as exc:
            raise ReconciliationError(f"SSH readiness failed: {exc}") from exc

        if current_identity:
            save_vm_identity(current_identity, health.public_ip)

        _logger.info("VM ready at %s", health.public_ip)
        return ReconciliationResult(
            success=True,
            message=f"VM ready at {health.public_ip}",
        )

    def reconcile_tunnel(self) -> ReconciliationResult:
        """Ensure the persistent SOCKS tunnel is running to the correct VM IP.

        Detects stale tunnels (pointing to old VM IP after preemption).
        """
        self._progress("CHECKING_TUNNEL")
        name = self._config.cloud.gcp.instance.name
        instance = self._compute.get_instance(name)
        if not instance:
            raise ReconciliationError("VM does not exist")
        health = self._compute.health(instance)
        if not health.running or not health.public_ip:
            raise ReconciliationError("VM is not running")

        current_ip = health.public_ip
        info = self._managed_tunnel.status()

        if info.running and info.owned_by_spotproxy:
            if info.target_ip == current_ip:
                _logger.debug("Tunnel already healthy at %s", current_ip)
                return ReconciliationResult(
                    success=True,
                    message=f"Tunnel healthy at {current_ip}",
                )
            else:
                _logger.info(
                    "Tunnel stale: targeting %s, VM is now %s",
                    info.target_ip,
                    current_ip,
                )
                try:
                    self._managed_tunnel.stop()
                except TunnelError:
                    pass

        if info.running and not info.owned_by_spotproxy:
            _logger.warning(
                "Port %d occupied by foreign process %s, cannot manage tunnel",
                self._config.tunnel.bind_port,
                info.pid,
            )
            raise ReconciliationError(
                f"Port {self._config.tunnel.bind_port} occupied by foreign process"
            )

        _logger.info("Starting tunnel to %s", current_ip)
        self._progress("STARTING_TUNNEL")
        _logger.debug("Tunnel decision: create or replace persistent tunnel")
        try:
            self._managed_tunnel.start(health.public_ip, current_ip)
        except TunnelError as e:
            raise ReconciliationError(f"Failed to start tunnel: {e}") from e

        return ReconciliationResult(
            success=True,
            message=f"Tunnel started to {current_ip}",
        )

    def reconcile_proxy(self) -> ReconciliationResult:
        """Verify the proxy path works: tunnel + exit IP matches VM IP."""
        self._progress("VERIFYING_PROXY")
        name = self._config.cloud.gcp.instance.name
        instance = self._compute.get_instance(name)
        if not instance:
            raise ReconciliationError("VM does not exist")
        health = self._compute.health(instance)
        if not health.running or not health.public_ip:
            raise ReconciliationError("VM is not running")

        if not self._managed_tunnel.check()[0]:
            raise ProxyPathError("Tunnel is not healthy")

        _logger.debug("Proxy decision: verify SOCKS path and exit IP")

        checker = ProxyChecker(self._config.proxy, self._config.tunnel)
        result = checker.check(health.public_ip)

        if not result.reachable:
            raise ProxyPathError(
                f"Proxy unreachable: {result.error or 'unknown error'}"
            )

        if result.observed_ip != health.public_ip:
            raise ProxyPathError(
                f"Exit IP mismatch: expected {health.public_ip}, got {result.observed_ip}"
            )

        _logger.info("Proxy verified: exit IP = %s", result.observed_ip)
        return ReconciliationResult(
            success=True,
            message=f"Proxy verified: exit IP = {result.observed_ip}",
        )

    def reconcile_redsocks(self) -> ReconciliationResult:
        """Ensure the system redsocks service is configured and healthy."""
        self._progress("CHECKING_REDSOCKS")
        if self._redsocks.is_healthy():
            _logger.debug("Redsocks service healthy; no action required")
            return ReconciliationResult(success=True, message="redsocks service healthy")

        configuration = self._redsocks.inspect_configuration()
        if not configuration.matches:
            mismatches = ", ".join(
                f"{key} expected={expected} configured={configured}"
                for key, (expected, configured) in configuration.mismatches.items()
            )
            raise ReconciliationError(
                f"Redsocks configuration mismatch in {configuration.path}: {mismatches}; "
                "run `pyspotproxy doctor fix`"
            )

        _logger.debug("Redsocks decision: ensure systemd service active and enabled")
        try:
            self._redsocks.ensure_service()
        except RedsocksError as e:
            raise ReconciliationError(f"Failed to ensure redsocks.service: {e}") from e

        if not self._redsocks.is_healthy():
            raise ReconciliationError("redsocks.service is not listening with the expected configuration")

        return ReconciliationResult(success=True, message="redsocks service started or reused")

    def reconcile_routing(
        self,
        enable_routing: bool = True,
        preserve_leak_protection: bool = False,
    ) -> ReconciliationResult:
        """Ensure nftables routing is configured for configured users.

        Args:
            enable_routing: If True, ensure routing is active.
                          If False, ensure routing is disabled.
        """
        self._progress("RECONCILING_ROUTING")
        config_uids = []
        for username in self._config.routing.users:
            try:
                uid = self._router._get_uid(username)
                config_uids.append(uid)
                _logger.debug("Routing user %s -> UID %s", username, uid)
            except ValueError as e:
                _logger.warning("Skipping invalid user %s: %s", username, e)

        if not enable_routing:
            _logger.debug("Routing decision: disabled by safety/state request")
            if preserve_leak_protection or getattr(self, "_fail_closed_routing", False):
                self._router.enable(
                    config_uids,
                    list(self._config.routing.ports),
                    self._config.routing.redsocks.bind_port,
                    proxy_available=False,
                )
                return ReconciliationResult(success=True, message="Routing fail-closed protections active")
            if self._router.is_active():
                _logger.info("Disabling routing...")
                self._router.disable()
            return ReconciliationResult(success=True, message="Routing disabled")

        if self._router.is_active():
            current_uids = set(self._router.get_runtime_uids())
            desired_uids = set(config_uids)
            policy = self._router.inspect_policy(
                self._config.routing.ports,
                self._config.routing.redsocks.bind_port,
            )
            if current_uids == desired_uids and policy.healthy:
                _logger.debug("Routing state matches desired state; no action required")
                return ReconciliationResult(
                    success=True,
                    message=f"Routing already active with {len(config_uids)} users",
                )
            _logger.info("Updating routing set...")
            _logger.debug(
                "Routing state differs current_uids=%s desired_uids=%s",
                sorted(current_uids),
                sorted(desired_uids),
            )

        try:
            self._router.enable(
                config_uids,
                list(self._config.routing.ports),
                self._config.routing.redsocks.bind_port,
            )
        except (NftablesError, SubprocessTimeout) as e:
            raise ReconciliationError(f"Failed to configure nftables: {e}") from e

        return ReconciliationResult(
            success=True,
            message=f"Routing configured with {len(config_uids)} users",
        )

    def reconcile_full(self, enable_routing: bool = True) -> ReconciliationResult:
        """Run full reconciliation in the correct order.

        Args:
            enable_routing: Whether to enable routing. Set to False when proxy
                           path is unhealthy to avoid black-holing configured users.
        """
        started = time.monotonic()
        self._progress("RECONCILING")
        _logger.debug(
            "Reconciliation pass started enable_routing=%s verbose=%s",
            enable_routing,
            getattr(self, "_verbose", False),
        )
        vm_result = self.reconcile_vm()
        tunnel_result = self.reconcile_tunnel()

        try:
            proxy_result = self.reconcile_proxy()
        except ProxyPathError:
            _logger.warning(
                "Proxy unhealthy -> routing intentionally disabled"
            )
            self._fail_closed_routing = True
            try:
                self.reconcile_routing(enable_routing=False)
            finally:
                self._fail_closed_routing = False
            elapsed = time.monotonic() - started
            result = ReconciliationResult(
                success=False,
                message="Proxy path unhealthy, routing fail-closed protections active",
                state=self.inspect(),
                changed=1,
                components={"vm": "ready", "tunnel": "ready", "proxy": "unhealthy", "routing": "fail-closed"},
                elapsed=elapsed,
            )
            _logger.debug(
                "Reconciliation summary changed=%s healthy=%s vm=%s tunnel=%s redsocks=unchanged routing=fail-closed elapsed=%.2fs",
                result.changed, result.success, vm_result.message, tunnel_result.message, elapsed,
            )
            return result

        try:
            redsocks_result = self.reconcile_redsocks()
        except ReconciliationError:
            _logger.warning("Redsocks unhealthy -> routing intentionally disabled")
            self._fail_closed_routing = True
            try:
                self.reconcile_routing(enable_routing=False)
            finally:
                self._fail_closed_routing = False
            raise
        routing_result = self.reconcile_routing(enable_routing=enable_routing)

        elapsed = time.monotonic() - started
        components = {
            "vm": "changed" if "provision" in vm_result.message.lower() or "start" in vm_result.message.lower() else "reused",
            "tunnel": "changed" if "started" in tunnel_result.message.lower() else "reused",
            "redsocks": "changed" if "started" in redsocks_result.message.lower() else "reused",
            "routing": "reused" if "already active" in routing_result.message.lower() else "changed",
        }
        changed = sum(value == "changed" for value in components.values())
        result = ReconciliationResult(
            success=True,
            message="Full reconciliation complete",
            changed=changed,
            components=components,
            elapsed=elapsed,
        )
        _logger.debug(
            "Proxy verified -> routing restored; Reconciliation summary changed=%s healthy=true vm=%s tunnel=%s redsocks=%s routing=%s elapsed=%.2fs",
            changed,
            components["vm"], components["tunnel"], components["redsocks"], components["routing"], elapsed,
        )
        return result

    def reprovision_full(self) -> ReconciliationResult:
        """Replace the managed VM and converge the complete proxy path.

        This deliberately does not reuse the normal VM reconciliation decision:
        an operator request always destroys an existing managed instance.
        Routing remains disabled until the new proxy path has been verified.
        """
        started = time.monotonic()
        name = self._config.cloud.gcp.instance.name
        previous_instance = None
        tracked_identity = load_vm_identity() or {}
        previous_identity = tracked_identity.get("instance_id")

        self._progress("REPROVISIONING")
        _logger.info("REPROVISION_REQUESTED instance=%s", name)

        try:
            self._progress("SUSPENDING_ROUTING")
            self.reconcile_routing(enable_routing=False)
            _logger.info("ROUTING_SUSPENDED instance=%s", name)
        except Exception as exc:
            raise ReconciliationError(f"failed to disable routing: {exc}") from exc

        try:
            previous_instance = self._compute.get_instance(name)
            if previous_instance is not None:
                previous_identity = previous_identity or previous_instance.instance_id
            previous_public_ip = (
                previous_instance.public_ip
                if previous_instance is not None
                else tracked_identity.get("public_ip")
            )
            _logger.debug(
                "Previous VM identity=%s public_ip=%s",
                previous_identity or "<none>", previous_public_ip or "<none>",
            )
            self._progress("STOPPING_TUNNEL")
            tunnel_info = self._managed_tunnel.status()
            if tunnel_info.running:
                if not tunnel_info.owned_by_spotproxy:
                    raise ReconciliationError(
                        "failed to terminate managed tunnel: tunnel port is owned by a foreign process"
                    )
                self._managed_tunnel.stop()
            _logger.info("TUNNEL_STOPPED pid=%s", tunnel_info.pid or "<none>")
        except ReconciliationError:
            raise
        except Exception as exc:
            raise ReconciliationError(f"failed to terminate managed tunnel: {exc}") from exc

        try:
            self._progress("DELETING_VM")
            if previous_instance is not None:
                _logger.info("VM_DELETE_STARTED instance=%s", name)
                self._compute.delete_instance(previous_instance)
                deadline = time.monotonic() + REPROVISION_DELETE_WAIT_SECONDS
                while time.monotonic() < deadline:
                    if self._compute.get_instance(name) is None:
                        break
                    time.sleep(REPROVISION_DELETE_POLL_SECONDS)
                else:
                    raise ReconciliationError("old VM deletion was not confirmed")
                _logger.info("VM_DELETED instance=%s", name)
            else:
                _logger.info("VM_DELETE_SKIPPED instance=%s absent", name)
        except ReconciliationError:
            raise
        except Exception as exc:
            raise ReconciliationError(f"failed to delete old VM: {exc}") from exc

        try:
            self._progress("PROVISIONING_VM")
            _logger.info("VM_CREATE_STARTED instance=%s", name)
            public_key = self._config.ssh.public_key.read_text().strip()
            new_instance = self._compute.create_instance(
                ssh_username=self._config.ssh.username,
                ssh_public_key=public_key,
            )
            new_health = self._compute.health(new_instance)
            if not new_health.running:
                self._progress("WAITING_FOR_VM")
                self._compute.start_instance(new_instance)
                new_health = self._compute.health_by_instance_name(name)
            if not new_health.running:
                raise ReconciliationError("replacement VM never became RUNNING")
            if not new_health.public_ip:
                raise ReconciliationError("replacement VM has no public IP")
            new_identity = new_instance.instance_id
            identity_changed = True
            _logger.info(
                "VM_CREATED instance_id=%s public_ip=%s", new_identity or "<none>", new_health.public_ip
            )
            if identity_changed:
                _logger.info("VM_IDENTITY_CHANGED old=%s new=%s", previous_identity, new_identity)
            self._progress("PREPARING_SSH")
            self._ssh_provisioner.prepare_for_vm(
                new_health.public_ip,
                replacement=identity_changed,
                previous_identity=previous_identity,
                current_identity=new_identity,
            )
            self._progress("WAITING_FOR_SSH")
            if not self._ssh_provisioner.test(new_health.public_ip).ready:
                self._ssh_provisioner.wait_until_ready(new_health.public_ip)
            _logger.info("SSH_READY public_ip=%s", new_health.public_ip)
            if new_identity:
                save_vm_identity(str(new_identity), new_health.public_ip)
        except ReconciliationError:
            raise
        except Exception as exc:
            raise ReconciliationError(f"failed to provision replacement: {exc}") from exc

        try:
            self.reconcile_tunnel()
        except Exception as exc:
            raise ReconciliationError(f"tunnel establishment failure: {exc}") from exc
        try:
            self.reconcile_proxy()
        except Exception as exc:
            raise ReconciliationError(f"proxy verification failure: {exc}") from exc
        try:
            self.reconcile_redsocks()
        except Exception as exc:
            raise ReconciliationError(f"redsocks health failure: {exc}") from exc
        try:
            self.reconcile_routing(enable_routing=True)
        except Exception as exc:
            raise ReconciliationError(f"routing restoration failure: {exc}") from exc

        elapsed = time.monotonic() - started
        _logger.info("REPROVISION_COMPLETED instance=%s elapsed=%.2fs", name, elapsed)
        return ReconciliationResult(
            success=True,
            message=f"SpotProxy reprovisioned in {elapsed:.1f}s",
            changed=1,
            components={"vm": "replaced", "tunnel": "connected", "proxy": "verified", "routing": "restored"},
            elapsed=elapsed,
        )

    def _progress(self, phase: str) -> None:
        callback = getattr(self, "progress_callback", None)
        if callback is not None:
            callback(phase)

    def _read_supervisor_pid(self) -> int | None:
        """Read the supervisor PID from the runtime file."""
        from .runtime import get_runtime_paths
        paths = get_runtime_paths()
        if not paths.supervisor_pid.exists():
            return None
        try:
            return int(paths.supervisor_pid.read_text().strip())
        except (ValueError, OSError):
            return None

    def _is_supervisor_alive(self, pid: int | None) -> bool:
        """Check if a supervisor process is alive."""
        if pid is None:
            return False
        try:
            import os
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
