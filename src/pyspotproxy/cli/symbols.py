"""Unicode and ASCII symbol definitions for CLI output."""


class Symbols:
    """Symbol sets for different output modes."""

    UNICODE = {
        "running": "●",
        "inactive": "○",
        "operation": "◆",
        "success": "✓",
        "failure": "✗",
        "warning": "!",
        "connecting": "→",
        "waiting": "…",
        "spinner": "dots",
    }

    ASCII = {
        "running": "*",
        "inactive": "o",
        "operation": ">",
        "success": "+",
        "failure": "x",
        "warning": "!",
        "connecting": "->",
        "waiting": "...",
        "spinner": "line",
    }

    @classmethod
    def get(cls, style: str) -> dict[str, str]:
        """Get symbol set for the given style."""
        if style == "ascii":
            return cls.ASCII
        return cls.UNICODE
