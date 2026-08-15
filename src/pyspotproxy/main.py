import argparse
import sys

from .cli import CLIConsole
from .cli.parser import _preparse_presentation_args, SpotProxyArgumentParser
from .cloud.gcp import GCPCompute
from .config import Config
from .config_editor import ConfigEditor
from .doctor import (
    CheckContext,
    Doctor,
    DoctorCheckStatus,
    DoctorReport,
)
from .monitoring import SpotProxyMonitor
from .proxy import ProxyChecker
from .routing import NftablesRouter, RedsocksManager, RoutingStatus, UserStatus
from .ssh import SSHProvisioner
from .tunnel import SSHTunnel, TunnelError
from .tunnel.ssh import ManagedTunnel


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
    """Test existing tunnel without starting a new one."""
    managed = ManagedTunnel(config.ssh, config.tunnel)
    healthy, observed_ip = managed.check()

    if healthy:
        console.success("Tunnel is healthy")
        if observed_ip:
            console.kv("Exit IP", observed_ip)
    else:
        console.error("Tunnel is not healthy")
        if observed_ip:
            console.kv("Exit IP", observed_ip)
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


def provision(compute: GCPCompute, config: Config, console: CLIConsole) -> None:
    name = config.cloud.gcp.instance.name

    instance = compute.get_instance(name)

    if not instance:
        public_key = config.ssh.public_key.read_text().strip()
        with console.status(f"Creating Spot VM '{name}'..."):
            instance = compute.create_instance(
                ssh_username=config.ssh.username,
                ssh_public_key=public_key,
            )

    health = compute.health(instance)

    if not health.public_ip:
        console.error(f"VM '{name}' has no public IP")
        sys.exit(1)

    console.success("Spot VM created")

    with console.status("Waiting for SSH..."):
        ssh_provisioner = SSHProvisioner(config.ssh)
        ssh_provisioner.wait_until_ready(health.public_ip)
    console.success("SSH ready")

    with console.status("Provisioning remote server..."):
        ssh_provisioner.provision(health.public_ip)
    console.success("SpotProxy server ready")

    console.print()
    console.kv("Public IP", health.public_ip)


def status(compute: GCPCompute, config: Config, console: CLIConsole) -> None:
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
) -> RoutingStatus:
    """Get current routing status by querying runtime state."""
    router = NftablesRouter()
    redsocks = RedsocksManager(config.routing.redsocks, config.tunnel)

    active = router.is_active()
    runtime_users = router.get_runtime_users()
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

    return RoutingStatus(
        active=active,
        users=tuple(users),
        ports=config.routing.ports,
        redsocks_listening=redsocks_listening,
        socks_ready=socks_ready,
    )


def route_show(
    config: Config,
    config_editor: ConfigEditor,
    console: CLIConsole,
) -> None:
    """Show routing status."""
    status = _get_routing_status(config, config_editor, console)

    if status.active:
        sym = console._symbols["running"]
        console.print(f"{sym} SpotProxy routing active")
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


def route_enable(
    config: Config,
    config_editor: ConfigEditor,
    console: CLIConsole,
) -> None:
    """Enable routing for configured users."""
    from .routing import NftablesError, RedsocksError, SubprocessTimeout

    router = NftablesRouter()
    redsocks = RedsocksManager(config.routing.redsocks, config.tunnel)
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

    redsocks_started = False
    console.info("Starting redsocks...")
    try:
        redsocks.start()
        redsocks_started = True
    except RedsocksError as e:
        console.error("Could not start redsocks")
        for line in str(e).split("\n"):
            console.print(f"  {line}")
        sys.exit(1)

    if not redsocks.is_listening():
        console.error("Redsocks failed to start")
        sys.exit(1)
    console.success("Redsocks listening")

    console.info("Configuring nftables...")
    try:
        router.enable(uids, list(config.routing.ports), config.routing.redsocks.bind_port)
    except SubprocessTimeout as e:
        console.error("Failed to configure nftables")
        console.error(str(e))
        if redsocks_started:
            console.info("Cleaning up redsocks...")
            redsocks.stop()
        sys.exit(1)
    except NftablesError as e:
        console.error("Failed to configure nftables")
        for line in str(e).split("\n"):
            console.print(f"  {line}")
        if redsocks_started:
            console.info("Cleaning up redsocks...")
            redsocks.stop()
        sys.exit(1)

    console.success("Routing enabled")
    console.print()
    route_show(config, config_editor, console)


def route_disable(
    config: Config,
    config_editor: ConfigEditor,
    console: CLIConsole,
) -> None:
    """Disable routing.
    
    Removes nftables rules and stops pyspotproxy-owned redsocks.
    Does NOT modify persistent config or affect unrelated processes.
    Idempotent - safe to run when routing is already disabled.
    """
    router = NftablesRouter()
    redsocks = RedsocksManager(config.routing.redsocks, config.tunnel)

    if not router.is_active() and not redsocks.is_listening():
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

    if redsocks.is_listening():
        console.info("Stopping redsocks...")
        redsocks.stop()
        console.success("Redsocks stopped")
    else:
        console.info("No redsocks to stop")

    console.print()
    sym = console._symbols["inactive"]
    console.print(f"{sym} SpotProxy routing disabled")


def route_add(
    usernames: list[str],
    ephemeral: bool,
    config: Config,
    config_editor: ConfigEditor,
    console: CLIConsole,
) -> None:
    """Add users to routing.
    
    Persistent mode: Add to config always, add to nftables only if active.
    Ephemeral mode: Add to nftables only (fail if not active), never persist.
    """
    from .routing import NftablesError, SubprocessTimeout

    router = NftablesRouter()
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
    route_show(config, config_editor, console)


def route_remove(
    usernames: list[str],
    ephemeral: bool,
    config: Config,
    config_editor: ConfigEditor,
    console: CLIConsole,
) -> None:
    """Remove users from routing."""
    router = NftablesRouter()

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
    route_show(config, config_editor, console)


def _create_doctor_context(config: Config, vm_public_ip: str | None = None) -> CheckContext:
    """Create the doctor check context from config."""
    return CheckContext(
        ssh_private_key=config.ssh.private_key,
        ssh_public_key=config.ssh.public_key,
        tunnel_bind_host=config.tunnel.bind_host,
        tunnel_bind_port=config.tunnel.bind_port,
        redsocks_bind_host=config.routing.redsocks.bind_host,
        redsocks_bind_port=config.routing.redsocks.bind_port,
        routing_users=config.routing.users,
        routing_ports=config.routing.ports,
        redsocks_config_path="/run/pyspotproxy/redsocks.conf",
        vm_public_ip=vm_public_ip,
        ssh_username=config.ssh.username,
        ssh_port=config.ssh.port,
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
            if status == DoctorCheckStatus.OK:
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


def doctor_diagnose(config: Config, console: CLIConsole) -> None:
    """Run doctor diagnostics."""
    vm_public_ip = _get_vm_public_ip(compute, config)
    ctx = _create_doctor_context(config, vm_public_ip)
    doctor = Doctor(ctx)

    with console.status("Diagnosing..."):
        report = doctor.diagnose()

    console.print()
    console.print(f"[bold]pyspotproxy doctor[/bold]")
    _render_report(report, console)

    console.print()
    console.print(f"[bold]Result[/bold]")
    if report.healthy:
        console.success("All checks passed")
    else:
        error_count = len(report.errors)
        warning_count = len(report.warnings)
        if error_count > 0:
            console.error(f"{error_count} problem(s) found")
        if warning_count > 0:
            console.warning(f"{warning_count} warning(s)")
        console.print()
        if report.fixable_issues:
            console.print("[secondary]Run: pyspotproxy doctor fix[/secondary]")


def doctor_fix(config: Config, console: CLIConsole) -> None:
    """Run doctor diagnostics and fix any fixable issues."""
    compute = GCPCompute(config.cloud.gcp)
    vm_public_ip = _get_vm_public_ip(compute, config)
    ctx = _create_doctor_context(config, vm_public_ip)
    doctor = Doctor(ctx)

    console.print()
    console.operation("Diagnosing...")
    report = doctor.diagnose()

    fixable_errors = report.fixable_issues
    fixable_warnings = report.fixable_warnings
    manual_issues = report.manual_issues

    has_fixable = fixable_errors or fixable_warnings or doctor._has_system_redsocks_conflict()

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

    tunnel_needed = any(
        c.name == "Tunnel" and c.status == DoctorCheckStatus.WARNING and c.fixable
        for c in report.checks
    )

    if tunnel_needed and not vm_public_ip:
        console.print()
        console.error("Cannot start tunnel: VM is not running")
        console.print()
        console.print(f"[bold]pyspotproxy doctor[/bold]")
        _render_report(report, console)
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
        if doctor._has_system_redsocks_conflict():
            console.print()
            console.operation("Disabling system redsocks service...")
            final_report, _, service_actions = doctor.fix()
            for action in service_actions:
                console.success(action)
        else:
            final_report, _, service_actions = doctor.fix()

    if tunnel_needed and vm_public_ip:
        console.print()
        console.operation("Starting persistent tunnel...")
        try:
            from .tunnel.ssh import ManagedTunnel
            managed = ManagedTunnel(config.ssh, config.tunnel)
            managed.start(vm_public_ip, vm_public_ip)
            console.success("Tunnel started")
        except TunnelError as e:
            console.error(f"Tunnel error: {e}")
            sys.exit(1)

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

    subparsers = parser.add_subparsers(
        dest="command",
        required=False,
    )

    subparsers.add_parser(
        "provision",
        help="Provision the configured Spot VM",
    )

    subparsers.add_parser(
        "status",
        help="Show the Spot VM status",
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

    config = Config.from_file(args.config)

    cli_style = args.cli_style or config.cli.style
    monochrome = args.monochrome or config.cli.monochrome
    animations = config.cli.animations

    console = CLIConsole(
        style=cli_style,
        monochrome=monochrome,
        animations=animations,
    )

    compute = GCPCompute(config.cloud.gcp)
    config_editor = ConfigEditor(args.config)

    match args.command:
        case "provision":
            provision(compute, config, console)

        case "status":
            status(compute, config, console)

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
            else:
                show_help([args.help_command], style=cli_style, monochrome=monochrome)
            sys.exit(0)

        case "route":
            if args.route_command is None:
                route_show(config, config_editor, console)
            else:
                match args.route_command:
                    case "enable":
                        route_enable(config, config_editor, console)

                    case "disable":
                        route_disable(config, config_editor, console)

                    case "status":
                        route_show(config, config_editor, console)

                    case "add":
                        route_add(
                            args.users,
                            args.ephemeral,
                            config,
                            config_editor,
                            console,
                        )

                    case "remove":
                        route_remove(
                            args.users,
                            args.ephemeral,
                            config,
                            config_editor,
                            console,
                        )

        case "doctor":
            if args.doctor_command is None or args.doctor_command == "diagnose":
                doctor_diagnose(config, console)
            elif args.doctor_command == "fix":
                doctor_fix(config, console)


if __name__ == "__main__":
    main()
