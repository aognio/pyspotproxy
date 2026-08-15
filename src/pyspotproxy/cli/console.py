"""CLI console wrapper for Rich-based terminal output."""

import sys
from contextlib import contextmanager
from typing import Any, Generator

from rich.console import Console
from rich.live import Live
from rich.status import Status

from .symbols import Symbols
from .styles import Styles


class CLIConsole:
    """Thin wrapper around Rich Console for semantic CLI output."""

    def __init__(
        self,
        style: str = "unicode",
        monochrome: bool = False,
        animations: bool = True,
        verbose: bool = False,
    ) -> None:
        self._style = style
        self._monochrome = monochrome
        self._animations = animations
        self._verbose = verbose
        self._symbols = Symbols.get(style)
        self._theme = Styles.get_theme(monochrome)

        self._console = Console(
            theme=self._theme,
            force_terminal=not self._is_redirected(),
            no_color=monochrome,
        )

        self._is_tty = sys.stdout.isatty() and not self._is_redirected()

    def _is_redirected(self) -> bool:
        """Check if output is redirected to a file."""
        return not sys.stdout.isatty()

    def _should_animate(self) -> bool:
        """Determine if animations should be shown."""
        return self._animations and self._is_tty

    def info(self, message: str) -> None:
        """Print info message."""
        self._console.print(f"[info]{message}[/info]")

    def success(self, message: str) -> None:
        """Print success message."""
        sym = self._symbols["success"]
        self._console.print(f"[success]{sym} {message}[/success]")

    def warning(self, message: str) -> None:
        """Print warning message."""
        sym = self._symbols["warning"]
        self._console.print(f"[warning]{sym} {message}[/warning]")

    def error(self, message: str) -> None:
        """Print error message."""
        sym = self._symbols["failure"]
        self._console.print(f"[error]{sym} {message}[/error]")

    def detail(self, message: str) -> None:
        """Print detail/secondary message."""
        self._console.print(f"[secondary]{message}[/secondary]")

    def debug(self, message: str) -> None:
        """Print a diagnostic message only in verbose mode."""
        if self._verbose:
            self._console.print(f"[secondary]\\[debug] {message}[/secondary]")

    def operation(self, message: str) -> None:
        """Print operation in progress message."""
        sym = self._symbols["operation"]
        self._console.print(f"[operation]{sym} {message}[/operation]")

    def kv(self, key: str, value: str) -> None:
        """Print key-value pair."""
        self._console.print(f"[secondary]{key:12}[/secondary] [address]{value}[/address]")

    def heading(self, name: str, status_sym: str, status_text: str) -> None:
        """Print a heading with status symbol and text."""
        self._console.print(f"{status_sym} [name]{name}[/name]")
        self._console.print(f"  [secondary]{status_text}[/secondary]")

    def status_line(self, message: str) -> None:
        """Print a single status line."""
        self._console.print(message)

    @contextmanager
    def status(self, message: str) -> Generator[Status, None, None]:
        """Context manager for animated status display."""
        if self._should_animate():
            with self._console.status(
                f"[operation]{self._symbols['operation']} {message}[/operation]",
                spinner=self._symbols["spinner"],
            ) as status_obj:
                yield status_obj
        else:
            self.operation(message)
            yield None

    def print(self, *args: Any, **kwargs: Any) -> None:
        """Direct print to console."""
        self._console.print(*args, **kwargs)

    def clear(self) -> None:
        """Clear the console."""
        self._console.clear()
