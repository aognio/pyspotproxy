"""Semantic style definitions for CLI output."""

from rich.style import Style
from rich.theme import Theme


class Styles:
    """Semantic color styles."""

    SUCCESS = "green"
    ERROR = "red"
    WARNING = "yellow"
    INFO = "cyan"
    SECONDARY = "dim"
    ADDRESS = "cyan"
    NAME = "bold"
    OPERATION = "cyan"

    @classmethod
    def get_theme(cls, monochrome: bool = False) -> Theme:
        """Get Rich theme with semantic styles."""
        if monochrome:
            custom_styles = {}
        else:
            custom_styles = {
                "success": cls.SUCCESS,
                "error": cls.ERROR,
                "warning": cls.WARNING,
                "info": cls.INFO,
                "secondary": cls.SECONDARY,
                "address": cls.ADDRESS,
                "name": cls.NAME,
                "operation": cls.OPERATION,
            }

        return Theme(custom_styles)
