"""Custom ArgumentParser with Rich-styled help and error output."""

import argparse
import sys
from typing import Any

from rich.console import Console
from rich.markdown import Markdown
from rich.table import Table
from rich.text import Text

from .symbols import Symbols
from .styles import Styles


def _preparse_presentation_args() -> tuple[str, bool]:
    """Quick parse of presentation arguments before full parser construction."""
    argv = sys.argv[1:]
    style = "unicode"
    monochrome = False

    for arg in argv:
        if arg == "--cli-style=ascii":
            style = "ascii"
        elif arg == "--cli-style":
            idx = argv.index(arg)
            if idx + 1 < len(argv):
                style = argv[idx + 1]
        elif arg == "--monochrome":
            monochrome = True

    return style, monochrome


def print_version(version: str) -> None:
    """Print version and exit."""
    print(f"pyspotproxy {version}")


class RichHelpFormatter(argparse.RawDescriptionHelpFormatter):
    """Custom formatter that produces Rich-styled help output."""

    def __init__(
        self,
        prog: str,
        console: Console,
        symbols: dict[str, str],
        **kwargs: Any,
    ) -> None:
        super().__init__(prog, **kwargs)
        self._console = console
        self._symbols = symbols
        self._prog = prog

    def format_help(self) -> str:
        """Produce Rich-styled help text."""
        lines: list[str] = []

        lines.append("")
        lines.append(f"[bold]{self._prog}[/bold]")
        lines.append("")
        lines.append("  Disposable cloud proxy orchestration")
        lines.append("")
        lines.append("[secondary]Usage[/secondary]")
        lines.append(f"  {self._prog} \\[options] COMMAND")
        lines.append("")

        lines.append("[secondary]Commands[/secondary]")
        for action in self._prog_actions():
            if not action.option_strings and action.dest != "command":
                lines.append(f"  {action.metavar or action.dest:<14}[secondary]{action.help or ''}[/secondary]")

        lines.append("")
        lines.append("[secondary]Options[/secondary]")

        for action in self._prog_actions():
            if action.option_strings:
                opts = ", ".join(action.option_strings)
                if action.nargs == 0:
                    lines.append(f"  {opts:<22}[secondary]{action.help or ''}[/secondary]")
                elif action.nargs == "+":
                    metavar = action.metavar or "N"
                    lines.append(f"  {opts:<22} {metavar:<22}[secondary]{action.help or ''}[/secondary]")
                else:
                    metavar = action.metavar or action.dest.upper()
                    lines.append(f"  {opts:<22} {metavar:<22}[secondary]{action.help or ''}[/secondary]")

        lines.append(f"  -h, --help{' '*18}[secondary]Show help[/secondary]")
        lines.append("")

        return "\n".join(lines)

    def format_usage(self) -> str:
        return f"usage: {self._prog} [-h] [-v] [--sudo] [--config CONFIG] [--cli-style {{unicode,ascii}}] [--monochrome] COMMAND ..."

    def _prog_actions(self) -> list[argparse.Action]:
        """Get parser-level actions."""
        try:
            if hasattr(self._root_section, 'group_actions'):
                return [a for a in self._root_section.group_actions]
        except (AttributeError, TypeError):
            pass
        return []

    def format_usage(self) -> str:
        return f"usage: {self._prog} [-h] [-v] [--sudo] [--config CONFIG] [--cli-style {{unicode,ascii}}] [--monochrome] COMMAND ..."

    def format_version(self) -> str:
        return ""


class SubcommandHelpFormatter(argparse.RawDescriptionHelpFormatter):
    """Formatter for subcommand help (e.g., provision --help)."""

    def __init__(
        self,
        prog: str,
        console: Console,
        symbols: dict[str, str],
        command_name: str,
        command_help: str,
        **kwargs: Any,
    ) -> None:
        super().__init__(prog, **kwargs)
        self._console = console
        self._symbols = symbols
        self._prog = prog
        self._command_name = command_name
        self._command_help = command_help

    def format_help(self) -> str:
        lines: list[str] = []

        lines.append("")
        lines.append(f"[bold]{self._prog}[/bold]")
        lines.append("")
        lines.append(f"  {self._command_help or ''}")
        lines.append("")
        lines.append("[secondary]Usage[/secondary]")
        lines.append(f"  {self._prog} \\[options]")
        lines.append("")

        lines.append("[secondary]Options[/secondary]")

        for action in self._root_section.group_actions:
            if action.option_strings:
                opts = ", ".join(action.option_strings)
                metavar = action.metavar or (action.dest.upper() if action.dest != "command" else "")
                help_text = action.help or ""
                if metavar:
                    lines.append(f"  {opts:<14} {metavar:<18}[secondary]{help_text}[/secondary]")
                else:
                    lines.append(f"  {opts:<32}[secondary]{help_text}[/secondary]")

        lines.append(f"  -h, --help{' '*18}[secondary]Show help[/secondary]")
        lines.append("")

        return "\n".join(lines)


class SubparserHelpAction(argparse.Action):
    """Custom action to intercept -h/--help on subparsers."""

    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: Any,
        option_string: str | None = None,
    ) -> None:
        parser.print_help()
        parser.exit()


class SpotProxyParserFactory:
    """Factory for creating parsers with proper styling."""

    def __init__(self, style: str = "unicode", monochrome: bool = False) -> None:
        self._style = style
        self._monochrome = monochrome
        self._symbols = Symbols.get(style)
        self._theme = Styles.get_theme(monochrome)
        self._console = Console(
            theme=self._theme,
            force_terminal=sys.stdout.isatty(),
            no_color=monochrome,
        )

    def create_subparser_formatter(
        self, prog: str, command_name: str, command_help: str
    ) -> SubcommandHelpFormatter:
        """Create a formatter for a subcommand."""
        return SubcommandHelpFormatter(
            prog=prog,
            console=self._console,
            symbols=self._symbols,
            command_name=command_name,
            command_help=command_help,
            indent_increment=2,
            max_help_position=30,
            width=80,
        )

    def print_error(self, message: str) -> None:
        """Print a styled error message."""
        sym = self._symbols["failure"]
        self._console.print(f"[error]{sym} {message}[/error]")

    def print_hint(self, message: str) -> None:
        """Print a styled hint message."""
        self._console.print()
        self._console.print(f"[secondary]{message}[/secondary]")

    def print_main_help(self, formatter: RichHelpFormatter) -> None:
        """Print main help."""
        self._console.print(formatter.format_help())


class SpotProxyArgumentParser(argparse.ArgumentParser):
    """Custom ArgumentParser with Rich-styled output."""

    def __init__(
        self,
        *,
        prog: str | None = None,
        style: str = "unicode",
        monochrome: bool = False,
        **kwargs: Any,
    ) -> None:
        if prog is None:
            prog = "pyspotproxy"

        self._style = style
        self._monochrome = monochrome
        self._symbols = Symbols.get(style)
        self._theme = Styles.get_theme(monochrome)

        self._console = Console(
            theme=self._theme,
            force_terminal=sys.stdout.isatty(),
            no_color=monochrome,
        )

        self._prog = prog
        super().__init__(prog=prog, **kwargs)

    def format_help(self) -> str:
        """Produce Rich-styled help text."""
        lines: list[str] = []

        is_subparser = " " in self._prog

        lines.append("")
        lines.append(f"[bold]{self._prog}[/bold]")

        if is_subparser:
            # Subcommand help format
            # Try to find the command name from prog
            parts = self._prog.split()
            if len(parts) >= 2:
                cmd_name = parts[-1]
                lines.append("")
                lines.append(f"  {cmd_name} subcommand")
            lines.append("")
            lines.append("[secondary]Usage[/secondary]")
            usage_parts = [self._prog, "\\[options]"]
            # Add positional arguments to usage
            for action in self._actions:
                if not action.option_strings and action.dest not in ("command", "route_command") and action.help != argparse.SUPPRESS:
                    metavar = action.metavar or action.dest.upper()
                    if action.nargs == "+":
                        usage_parts.append(f"{metavar} [...]")
                    else:
                        usage_parts.append(metavar)
            lines.append("  " + " ".join(usage_parts))
            lines.append("")
            lines.append("[secondary]Options[/secondary]")
        else:
            # Main help format
            lines.append("")
            lines.append("  Disposable cloud proxy orchestration")
            lines.append("")
            lines.append("[secondary]Usage[/secondary]")
            lines.append(f"  {self._prog} \\[options] COMMAND")
            lines.append("")

            if hasattr(self, '_subparsers') and self._subparsers is not None:
                lines.append("[secondary]Commands[/secondary]")
                for action in self._subparsers._group_actions:
                    if isinstance(action, argparse._SubParsersAction):
                        for choice_action in action._choices_actions:
                            cmd_name = choice_action.metavar
                            help_text = choice_action.help or ''
                            lines.append(f"  {cmd_name:<14}[secondary]{help_text}[/secondary]")

            lines.append("")
            lines.append("[secondary]Options[/secondary]")

        # Add positional arguments for subcommands (shown in Usage line above)
        # Note: positional arguments are now included in the Usage line
        # Keeping this section empty for potential future use of positional help text
        if is_subparser:
            pass
            lines.append("")

        shown_help = False
        for action in self._actions:
            if action.option_strings and action.dest not in ("command", "route_command") and action.help != argparse.SUPPRESS:
                opts = ", ".join(action.option_strings)
                if action.dest == "help":
                    lines.append(f"  {opts:<22}[secondary]Show help[/secondary]")
                    shown_help = True
                    continue
                if action.nargs == 0:
                    lines.append(f"  {opts:<22}[secondary]{action.help or ''}[/secondary]")
                elif action.nargs == "+":
                    metavar = action.metavar or "N"
                    lines.append(f"  {opts:<22} {metavar:<22}[secondary]{action.help or ''}[/secondary]")
                else:
                    metavar = action.metavar
                    if metavar == "HELP":
                        continue
                    if metavar:
                        # Format as --config PATH
                        opt_str = f"{opts} {metavar}"
                        lines.append(f"  {opt_str:<22}[secondary]{action.help or ''}[/secondary]")
                    else:
                        lines.append(f"  {opts:<22}[secondary]{action.help or ''}[/secondary]")

        if not shown_help:
            lines.append(f"  -h, --help{' '*18}[secondary]Show help[/secondary]")
        lines.append("")

        return "\n".join(lines)

    def print_help(self, file: Any = None) -> None:
        """Print styled help to stdout."""
        self._console.print(self.format_help())
        sys.exit(0)

    def print_usage(self, file: Any = None) -> None:
        """Print styled usage to stderr."""
        if file is None:
            file = sys.stderr
        self._console.print(self.format_usage(), file=file)

    def error(self, message: str) -> None:
        """Print styled error message and exit."""
        # Try to reformat argparse's invalid choice messages
        if "invalid choice:" in message and "choose from" in message:
            # Extract the invalid value
            import re
            match = re.search(r"invalid choice: '([^']+)'", message)
            if match:
                invalid_cmd = match.group(1)
                sym = self._symbols["failure"]
                self._console.print(f"[error]{sym} Unknown command '{invalid_cmd}'[/error]")
                self._console.print()
                self._console.print("[secondary]Run pyspotproxy --help for available commands.[/secondary]")
                sys.exit(2)

        sym = self._symbols["failure"]
        self._console.print(f"[error]{sym} {message}[/error]")
        self._console.print()
        self._console.print("[secondary]Run pyspotproxy --help for available commands.[/secondary]")
        sys.exit(2)

    def exit(self, status: int = 0, message: str | None = None) -> None:
        """Exit with optional message."""
        if message:
            self._console.print(message)
        sys.exit(status)


class SpotProxySubparser(argparse.Action):
    """Custom action for subparser help."""

    pass
