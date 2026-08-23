"""Help command for pyspotproxy CLI.

This module provides a help system that introspects the parser structure
to generate help text dynamically, avoiding duplication of command metadata.
"""

import argparse
import sys
from typing import Any

from rich.console import Console
from rich.table import Table


class HelpFormatter:
    """Rich-styled help formatter for pyspotproxy commands."""

    def __init__(
        self,
        style: str = "unicode",
        monochrome: bool = False,
    ) -> None:
        from .styles import Styles
        from .symbols import Symbols

        self._symbols = Symbols.get(style)
        self._theme = Styles.get_theme(monochrome)
        self._console = Console(
            theme=self._theme,
            force_terminal=sys.stdout.isatty(),
            no_color=monochrome,
        )

    def print_main_help(self) -> None:
        """Print main pyspotproxy help."""
        self._console.print()
        self._console.print("[bold]pyspotproxy[/bold]")
        self._console.print()
        self._console.print("  Disposable cloud proxy orchestration")
        self._console.print()
        self._console.print("[secondary]Usage[/secondary]")
        self._console.print("  pyspotproxy [options] COMMAND [args]")
        self._console.print()
        self._console.print("[secondary]Commands[/secondary]")
        self._console.print("  [run]provision[/run]           [secondary]Create and configure the Spot VM[/secondary]")
        self._console.print("  [run]reprovision[/run]         [secondary]Replace the Spot VM and restore operational service[/secondary]")
        self._console.print("  [run]vm-status[/run]          [secondary]Show Spot VM status (low-level)[/secondary]")
        self._console.print("  [run]start[/run]             [secondary]Start and maintain SpotProxy[/secondary]")
        self._console.print("  [run]stop[/run]              [secondary]Stop and destroy SpotProxy[/secondary]")
        self._console.print("  [run]status[/run]            [secondary]Operational status overview[/secondary]")
        self._console.print("  [run]monitor[/run]            [secondary]Continuously monitor the Spot VM[/secondary]")
        self._console.print("  [run]proxy-check[/run]        [secondary]Verify traffic through the SOCKS proxy[/secondary]")
        self._console.print("  [run]route[/run]              [secondary]Manage transparent routing[/secondary]")
        self._console.print("  [run]tunnel[/run]            [secondary]Manage persistent SOCKS tunnel[/secondary]")
        self._console.print("  [run]doctor[/run]             [secondary]Diagnose and repair prerequisites[/secondary]")
        self._console.print("  [run]destroy[/run]            [secondary]Destroy the Spot VM[/secondary]")
        self._console.print()
        self._console.print("[secondary]Additional Help[/secondary]")
        self._console.print("  [run]pyspotproxy help COMMAND[/run]   Show help for a command")
        self._console.print()
        self._console.print("[secondary]Options[/secondary]")
        self._console.print("  [run]--config PATH[/run]        [secondary]Configuration file[/secondary]")
        self._console.print("  [run]--cli-style[/run]         [secondary]Terminal symbol style (unicode/ascii)[/secondary]")
        self._console.print("  [run]--monochrome[/run]        [secondary]Disable colors[/secondary]")
        self._console.print("  [run]-v, --verbose[/run]       [secondary]Show detailed diagnostics and enable debug logging[/secondary]")
        self._console.print("  [run]--sudo[/run]              [secondary]Allow narrowly scoped non-interactive sudo operations[/secondary]")
        self._console.print("  [run]--version[/run]           [secondary]Show version[/secondary]")
        self._console.print("  [run]-h, --help[/run]          [secondary]Show help[/secondary]")
        self._console.print()

    def print_route_help(self) -> None:
        """Print help for route subcommand."""
        self._console.print()
        self._console.print("[bold]pyspotproxy route[/bold]")
        self._console.print()
        self._console.print("  Control transparent per-user routing through the Spot proxy.")
        self._console.print()
        self._console.print("[secondary]Usage[/secondary]")
        self._console.print("  pyspotproxy route <command> [options]")
        self._console.print()
        self._console.print("[secondary]Commands[/secondary]")
        self._console.print("  [run]enable[/run]             [secondary]Enable transparent routing[/secondary]")
        self._console.print("  [run]disable[/run]            [secondary]Disable transparent routing[/secondary]")
        self._console.print("  [run]status[/run]             [secondary]Show routing state[/secondary]")
        self._console.print("  [run]add[/run] USER [...]     [secondary]Add users to routing[/secondary]")
        self._console.print("  [run]remove[/run] USER [...]  [secondary]Remove users from routing[/secondary]")
        self._console.print()
        self._console.print("[secondary]Examples[/secondary]")
        self._console.print("  [secondary]pyspotproxy route enable[/secondary]")
        self._console.print("  [secondary]pyspotproxy route add user1[/secondary]")
        self._console.print("  [secondary]pyspotproxy route add user1 user2[/secondary]")
        self._console.print("  [secondary]pyspotproxy route add user1 --ephemeral[/secondary]")
        self._console.print("  [secondary]pyspotproxy route remove user1[/secondary]")
        self._console.print("  [secondary]pyspotproxy route disable[/secondary]")
        self._console.print()

    def print_route_enable_help(self) -> None:
        """Print help for route enable subcommand."""
        self._console.print()
        self._console.print("[bold]pyspotproxy route enable[/bold]")
        self._console.print()
        self._console.print("  Enable transparent routing for users configured in config.toml.")
        self._console.print()
        self._console.print("[secondary]Usage[/secondary]")
        self._console.print("  pyspotproxy route enable")
        self._console.print()
        self._console.print("  This command:")
        self._console.print("  • Starts the managed tunnel if the VM is running")
        self._console.print("  • Ensures the system redsocks.service is configured and running")
        self._console.print("  • Configures nftables to redirect traffic from routed users")
        self._console.print()
        self._console.print("[secondary]Prerequisites[/secondary]")
        self._console.print("  • VM must be provisioned (run: pyspotproxy provision)")
        self._console.print("  • Routed users must exist on the system")
        self._console.print("  • redsocks must be installed")
        self._console.print()

    def print_route_disable_help(self) -> None:
        """Print help for route disable subcommand."""
        self._console.print()
        self._console.print("[bold]pyspotproxy route disable[/bold]")
        self._console.print()
        self._console.print("  Disable transparent routing.")
        self._console.print()
        self._console.print("[secondary]Usage[/secondary]")
        self._console.print("  pyspotproxy route disable")
        self._console.print()
        self._console.print("  This command:")
        self._console.print("  • Removes pyspotproxy nftables routing rules")
        self._console.print("  • Leaves system redsocks.service running")
        self._console.print()
        self._console.print("  This does NOT:")
        self._console.print("  • Modify persistent user configuration")
        self._console.print("  • Stop the SOCKS tunnel")
        self._console.print("  • Affect system redsocks service")
        self._console.print()
        self._console.print("[secondary]Examples[/secondary]")
        self._console.print("  [secondary]pyspotproxy route disable[/secondary]")
        self._console.print()

    def print_route_add_help(self) -> None:
        """Print help for route add subcommand."""
        self._console.print()
        self._console.print("[bold]pyspotproxy route add[/bold]")
        self._console.print()
        self._console.print("  Add users to routing.")
        self._console.print()
        self._console.print("[secondary]Usage[/secondary]")
        self._console.print("  pyspotproxy route add USER [USER ...]")
        self._console.print()
        self._console.print("[secondary]Options[/secondary]")
        self._console.print("  [run]--ephemeral[/run]         [secondary]Do not persist to config[/secondary]")
        self._console.print()
        self._console.print("[secondary]Behavior[/secondary]")
        self._console.print("  Default (persistent):")
        self._console.print("  • Adds user to config.toml")
        self._console.print("  • Adds user to runtime nftables (if routing active)")
        self._console.print()
        self._console.print("  With --ephemeral:")
        self._console.print("  • Adds user to runtime nftables only (if routing active)")
        self._console.print("  • Does NOT modify config.toml")
        self._console.print("  • Fails if routing is not active")
        self._console.print()
        self._console.print("[secondary]Examples[/secondary]")
        self._console.print("  [secondary]pyspotproxy route add user1[/secondary]")
        self._console.print("  [secondary]pyspotproxy route add user1 user2[/secondary]")
        self._console.print("  [secondary]pyspotproxy route add user1 --ephemeral[/secondary]")
        self._console.print()

    def print_route_remove_help(self) -> None:
        """Print help for route remove subcommand."""
        self._console.print()
        self._console.print("[bold]pyspotproxy route remove[/bold]")
        self._console.print()
        self._console.print("  Remove users from routing.")
        self._console.print()
        self._console.print("[secondary]Usage[/secondary]")
        self._console.print("  pyspotproxy route remove USER [USER ...]")
        self._console.print()
        self._console.print("[secondary]Options[/secondary]")
        self._console.print("  [run]--ephemeral[/run]         [secondary]Do not modify config[/secondary]")
        self._console.print()
        self._console.print("[secondary]Examples[/secondary]")
        self._console.print("  [secondary]pyspotproxy route remove user1[/secondary]")
        self._console.print("  [secondary]pyspotproxy route remove user1 --ephemeral[/secondary]")
        self._console.print()

    def print_doctor_help(self) -> None:
        """Print help for doctor subcommand."""
        self._console.print()
        self._console.print("[bold]pyspotproxy doctor[/bold]")
        self._console.print()
        self._console.print("  Diagnose and repair SpotProxy prerequisites.")
        self._console.print()
        self._console.print("[secondary]Usage[/secondary]")
        self._console.print("  pyspotproxy doctor [command]")
        self._console.print()
        self._console.print("[secondary]Commands[/secondary]")
        self._console.print("  [run]diagnose[/run]            [secondary]Run diagnostics (read-only)[/secondary]")
        self._console.print("  [run]fix[/run]                [secondary]Repair fixable issues[/secondary]")
        self._console.print()
        self._console.print("[secondary]Examples[/secondary]")
        self._console.print("  [secondary]pyspotproxy doctor[/secondary]")
        self._console.print("  [secondary]pyspotproxy doctor diagnose[/secondary]")
        self._console.print("  [secondary]pyspotproxy doctor fix[/secondary]")
        self._console.print()

    def print_tunnel_help(self) -> None:
        """Print help for tunnel subcommand."""
        self._console.print()
        self._console.print("[bold]pyspotproxy tunnel[/bold]")
        self._console.print()
        self._console.print("  Manage the persistent SOCKS tunnel for transparent routing.")
        self._console.print()
        self._console.print("[secondary]Usage[/secondary]")
        self._console.print("  pyspotproxy tunnel <command>")
        self._console.print()
        self._console.print("[secondary]Commands[/secondary]")
        self._console.print("  [run]status[/run]             [secondary]Show current tunnel status[/secondary]")
        self._console.print("  [run]check[/run]             [secondary]Test tunnel health[/secondary]")
        self._console.print("  [run]start[/run]             [secondary]Start persistent tunnel[/secondary]")
        self._console.print("  [run]stop[/run]              [secondary]Stop persistent tunnel[/secondary]")
        self._console.print("  [run]restart[/run]           [secondary]Restart tunnel[/secondary]")
        self._console.print()
        self._console.print("[secondary]Examples[/secondary]")
        self._console.print("  [secondary]pyspotproxy tunnel[/secondary]")
        self._console.print("  [secondary]pyspotproxy tunnel status[/secondary]")
        self._console.print("  [secondary]pyspotproxy tunnel start[/secondary]")
        self._console.print("  [secondary]pyspotproxy tunnel stop[/secondary]")
        self._console.print()

    def print_tunnel_status_help(self) -> None:
        """Print help for tunnel status subcommand."""
        self._console.print()
        self._console.print("[bold]pyspotproxy tunnel status[/bold]")
        self._console.print()
        self._console.print("  Show current tunnel status without modifying anything.")
        self._console.print()
        self._console.print("[secondary]Usage[/secondary]")
        self._console.print("  pyspotproxy tunnel status")
        self._console.print()
        self._console.print("  This is an observational command — it does not create or")
        self._console.print("  modify the tunnel.")
        self._console.print()

    def print_tunnel_check_help(self) -> None:
        """Print help for tunnel check subcommand."""
        self._console.print()
        self._console.print("[bold]pyspotproxy tunnel check[/bold]")
        self._console.print()
        self._console.print("  Test existing tunnel health without starting a new one.")
        self._console.print()
        self._console.print("[secondary]Usage[/secondary]")
        self._console.print("  pyspotproxy tunnel check")
        self._console.print()
        self._console.print("  Exits with error if tunnel is not healthy.")
        self._console.print()

    def print_tunnel_start_help(self) -> None:
        """Print help for tunnel start subcommand."""
        self._console.print()
        self._console.print("[bold]pyspotproxy tunnel start[/bold]")
        self._console.print()
        self._console.print("  Start a persistent SOCKS tunnel to the Spot VM.")
        self._console.print()
        self._console.print("[secondary]Usage[/secondary]")
        self._console.print("  pyspotproxy tunnel start")
        self._console.print()
        self._console.print("  This command:")
        self._console.print("  • Verifies VM exists and is running")
        self._console.print("  • Verifies SSH is reachable")
        self._console.print("  • Starts a long-lived SSH SOCKS tunnel")
        self._console.print("  • Saves tunnel metadata to runtime directory")
        self._console.print()
        self._console.print("[secondary]Prerequisites[/secondary]")
        self._console.print("  • VM must be provisioned (run: pyspotproxy provision)")
        self._console.print()

    def print_tunnel_stop_help(self) -> None:
        """Print help for tunnel stop subcommand."""
        self._console.print()
        self._console.print("[bold]pyspotproxy tunnel stop[/bold]")
        self._console.print()
        self._console.print("  Stop the pyspotproxy-owned persistent tunnel.")
        self._console.print()
        self._console.print("[secondary]Usage[/secondary]")
        self._console.print("  pyspotproxy tunnel stop")
        self._console.print()
        self._console.print("  This command:")
        self._console.print("  • Stops ONLY pyspotproxy-owned tunnel")
        self._console.print("  • Does NOT stop tunnels owned by other processes")
        self._console.print()

    def print_tunnel_restart_help(self) -> None:
        """Print help for tunnel restart subcommand."""
        self._console.print()
        self._console.print("[bold]pyspotproxy tunnel restart[/bold]")
        self._console.print()
        self._console.print("  Restart the tunnel to the current Spot VM.")
        self._console.print()
        self._console.print("[secondary]Usage[/secondary]")
        self._console.print("  pyspotproxy tunnel restart")
        self._console.print()
        self._console.print("  This command:")
        self._console.print("  • Stops the current tunnel")
        self._console.print("  • Starts a new tunnel to the current VM IP")
        self._console.print("  • Useful after VM gets a new IP address")
        self._console.print()

    def print_unknown_command(self, path: list[str]) -> None:
        """Print error for unknown command path."""
        sym = self._symbols["failure"]
        self._console.print()
        self._console.print(f"[error]{sym} Unknown command '{' '.join(path)}'[/error]")
        self._console.print()

    def print_available_commands(self, commands: list[str]) -> None:
        """Print available commands."""
        self._console.print()
        self._console.print("[secondary]Available commands:[/secondary]")
        for cmd in commands:
            self._console.print(f"  [run]{cmd}[/run]")
        self._console.print()

    def print_start_help(self) -> None:
        """Print help for start subcommand."""
        self._console.print()
        self._console.print("[bold]pyspotproxy start[/bold]")
        self._console.print()
        self._console.print("  Start SpotProxy and continuously maintain the service.")
        self._console.print()
        self._console.print("[secondary]Usage[/secondary]")
        self._console.print("  pyspotproxy start [options]")
        self._console.print()
        self._console.print("[secondary]Options[/secondary]")
        self._console.print("  [run]--foreground[/run]       [secondary]Run supervisor in foreground (for systemd/containers)[/secondary]")
        self._console.print()
        self._console.print("  This command:")
        self._console.print("  • Ensures Spot VM exists (provisions if missing)")
        self._console.print("  • Establishes persistent SSH SOCKS tunnel")
        self._console.print("  • Verifies proxy exit IP matches VM IP")
        self._console.print("  • Ensures the system redsocks.service is healthy")
        self._console.print("  • Configures nftables routing")
        self._console.print("  • Runs a background supervisor that continuously reconciles")
        self._console.print()
        self._console.print("[secondary]Normal Operation[/secondary]")
        self._console.print("  [secondary]pyspotproxy start[/secondary]")
        self._console.print("  [secondary]pyspotproxy status[/secondary]")
        self._console.print("  [secondary]pyspotproxy stop[/secondary]")
        self._console.print()
        self._console.print("[secondary]Systemd[/secondary]")
        self._console.print("  [secondary]pyspotproxy start --foreground[/secondary]")
        self._console.print()

    def print_reprovision_help(self) -> None:
        self._console.print()
        self._console.print("[bold]pyspotproxy reprovision[/bold]")
        self._console.print()
        self._console.print("  Discard the current managed Spot VM and converge to a fresh operational proxy.")
        self._console.print()
        self._console.print("[secondary]Usage[/secondary]")
        self._console.print("  pyspotproxy reprovision")
        self._console.print()
        self._console.print("  Routing is disabled before replacement and restored only after SSH, the SOCKS tunnel,")
        self._console.print("  proxy exit IP, redsocks, and nftables are healthy. If no VM exists, a new one is provisioned.")
        self._console.print()
        self._console.print("[secondary]Warning[/secondary]")
        self._console.print("  This is an intentional destructive infrastructure operation.")
        self._console.print()

    def print_stop_help(self) -> None:
        """Print help for stop subcommand."""
        self._console.print()
        self._console.print("[bold]pyspotproxy stop[/bold]")
        self._console.print()
        self._console.print("  Stop SpotProxy and destroy the Spot VM.")
        self._console.print()
        self._console.print("  [secondary]Usage[/secondary]")
        self._console.print("  pyspotproxy stop")
        self._console.print()
        self._console.print("  This command:")
        self._console.print("  • Stops the background supervisor")
        self._console.print("  • Removes nftables routing rules")
        self._console.print("  • Leaves system redsocks.service active/enabled")
        self._console.print("  • Stops the managed SSH tunnel")
        self._console.print("  • Destroys the Spot VM")
        self._console.print("  • Cleans up runtime state")
        self._console.print()
        self._console.print("  [secondary]IMPORTANT: This destroys the cloud VM.[/secondary]")
        self._console.print()
        self._console.print("  [secondary]NOTE: SIGTERM / systemctl stop only stops the supervisor[/secondary]")
        self._console.print("  [secondary]      (does NOT destroy the VM).[/secondary]")
        self._console.print()

    def print_status_help(self) -> None:
        """Print help for status subcommand."""
        self._console.print()
        self._console.print("[bold]pyspotproxy status[/bold]")
        self._console.print()
        self._console.print("  Show SpotProxy operational status overview.")
        self._console.print()
        self._console.print("  [secondary]Usage[/secondary]")
        self._console.print("  pyspotproxy status")
        self._console.print()
        self._console.print("  Shows:")
        self._console.print("  • Supervisor state")
        self._console.print("  • Spot VM state")
        self._console.print("  • Tunnel health")
        self._console.print("  • redsocks state")
        self._console.print("  • Routing state")
        self._console.print()


# Command registry for help lookup
HELP_REGISTRY: dict[tuple[str, ...], callable] = {
    (): HelpFormatter().print_main_help,
    ("route",): HelpFormatter().print_route_help,
    ("route", "enable"): HelpFormatter().print_route_enable_help,
    ("route", "disable"): HelpFormatter().print_route_disable_help,
    ("route", "add"): HelpFormatter().print_route_add_help,
    ("route", "remove"): HelpFormatter().print_route_remove_help,
    ("doctor",): HelpFormatter().print_doctor_help,
    ("tunnel",): HelpFormatter().print_tunnel_help,
    ("tunnel", "status"): HelpFormatter().print_tunnel_status_help,
    ("tunnel", "check"): HelpFormatter().print_tunnel_check_help,
    ("tunnel", "start"): HelpFormatter().print_tunnel_start_help,
    ("tunnel", "stop"): HelpFormatter().print_tunnel_stop_help,
    ("tunnel", "restart"): HelpFormatter().print_tunnel_restart_help,
    ("start",): HelpFormatter().print_start_help,
    ("reprovision",): HelpFormatter().print_reprovision_help,
    ("stop",): HelpFormatter().print_stop_help,
    ("status",): HelpFormatter().print_status_help,
}


def get_available_commands(path: list[str]) -> list[str]:
    """Get available subcommands for a given path."""
    if not path:
        return ["provision", "vm-status", "start", "stop", "status", "monitor", "proxy-check", "route", "tunnel", "doctor", "destroy", "help"]
    if path == ["route"]:
        return ["enable", "disable", "add", "remove"]
    if path == ["doctor"]:
        return ["diagnose", "fix"]
    if path == ["tunnel"]:
        return ["status", "check", "start", "stop", "restart"]
    return []


def show_help(command_path: list[str], style: str = "unicode", monochrome: bool = False) -> bool:
    """Show help for the given command path.
    
    Returns True if help was shown, False if command not found.
    """
    formatter = HelpFormatter(style=style, monochrome=monochrome)
    key = tuple(command_path)
    
    if key in HELP_REGISTRY:
        HELP_REGISTRY[key]()
        return True
    
    # Check for unknown subcommand
    if len(key) > 0:
        parent_path = key[:-1]
        parent_commands = get_available_commands(parent_path)
        if parent_commands and key[-1] not in parent_commands:
            formatter.print_unknown_command(command_path)
            formatter.print_available_commands(parent_commands)
            return False
    
    return False


def get_command_help_formatter(
    command_path: list[str],
    style: str = "unicode",
    monochrome: bool = False,
) -> HelpFormatter:
    """Get a HelpFormatter configured for the given style."""
    return HelpFormatter(style=style, monochrome=monochrome)
