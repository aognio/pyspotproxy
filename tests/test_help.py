"""Tests for the help command and CLI help system."""

import subprocess
from unittest.mock import patch, Mock

import pytest

from pyspotproxy.cli.help import (
    HelpFormatter,
    show_help,
    get_available_commands,
    HELP_REGISTRY,
)


class TestHelpFormatter:
    """Tests for HelpFormatter class."""

    def test_print_main_help(self) -> None:
        """Should print main help with commands."""
        formatter = HelpFormatter(style="unicode", monochrome=False)
        formatter.print_main_help()

    def test_print_route_help(self) -> None:
        """Should print route help with subcommands."""
        formatter = HelpFormatter(style="unicode", monochrome=False)
        formatter.print_route_help()

    def test_print_route_enable_help(self) -> None:
        """Should print route enable help."""
        formatter = HelpFormatter(style="unicode", monochrome=False)
        formatter.print_route_enable_help()

    def test_print_route_disable_help(self) -> None:
        """Should print route disable help."""
        formatter = HelpFormatter(style="unicode", monochrome=False)
        formatter.print_route_disable_help()

    def test_print_route_add_help(self) -> None:
        """Should print route add help."""
        formatter = HelpFormatter(style="unicode", monochrome=False)
        formatter.print_route_add_help()

    def test_print_route_remove_help(self) -> None:
        """Should print route remove help."""
        formatter = HelpFormatter(style="unicode", monochrome=False)
        formatter.print_route_remove_help()

    def test_print_doctor_help(self) -> None:
        """Should print doctor help."""
        formatter = HelpFormatter(style="unicode", monochrome=False)
        formatter.print_doctor_help()

    def test_print_unknown_command(self) -> None:
        """Should print error for unknown command."""
        formatter = HelpFormatter(style="unicode", monochrome=False)
        formatter.print_unknown_command(["route", "frobnicate"])

    def test_print_available_commands(self) -> None:
        """Should print available commands."""
        formatter = HelpFormatter(style="unicode", monochrome=False)
        formatter.print_available_commands(["enable", "disable", "add"])


class TestShowHelp:
    """Tests for show_help function."""

    def test_show_main_help(self) -> None:
        """Should show main help for empty path."""
        result = show_help([], style="unicode", monochrome=False)
        assert result is True

    def test_show_route_help(self) -> None:
        """Should show route help."""
        result = show_help(["route"], style="unicode", monochrome=False)
        assert result is True

    def test_show_route_enable_help(self) -> None:
        """Should show route enable help."""
        result = show_help(["route", "enable"], style="unicode", monochrome=False)
        assert result is True

    def test_show_route_disable_help(self) -> None:
        """Should show route disable help."""
        result = show_help(["route", "disable"], style="unicode", monochrome=False)
        assert result is True

    def test_show_route_add_help(self) -> None:
        """Should show route add help."""
        result = show_help(["route", "add"], style="unicode", monochrome=False)
        assert result is True

    def test_show_route_remove_help(self) -> None:
        """Should show route remove help."""
        result = show_help(["route", "remove"], style="unicode", monochrome=False)
        assert result is True

    def test_show_doctor_help(self) -> None:
        """Should show doctor help."""
        result = show_help(["doctor"], style="unicode", monochrome=False)
        assert result is True

    def test_show_unknown_command_returns_false(self) -> None:
        """Should return False for unknown command."""
        result = show_help(["nonexistent"], style="unicode", monochrome=False)
        assert result is False

    def test_show_unknown_route_subcommand_returns_false(self) -> None:
        """Should return False for unknown route subcommand."""
        result = show_help(["route", "frobnicate"], style="unicode", monochrome=False)
        assert result is False


class TestGetAvailableCommands:
    """Tests for get_available_commands function."""

    def test_empty_path_returns_main_commands(self) -> None:
        """Should return main commands for empty path."""
        commands = get_available_commands([])
        assert "provision" in commands
        assert "status" in commands
        assert "monitor" in commands
        assert "route" in commands
        assert "doctor" in commands
        assert "destroy" in commands
        assert "help" in commands

    def test_route_path_returns_route_commands(self) -> None:
        """Should return route commands."""
        commands = get_available_commands(["route"])
        assert "enable" in commands
        assert "disable" in commands
        assert "add" in commands
        assert "remove" in commands

    def test_doctor_path_returns_doctor_commands(self) -> None:
        """Should return doctor commands."""
        commands = get_available_commands(["doctor"])
        assert "diagnose" in commands
        assert "fix" in commands

    def test_unknown_path_returns_empty(self) -> None:
        """Should return empty list for unknown path."""
        commands = get_available_commands(["unknown"])
        assert commands == []


class TestHelpRegistry:
    """Tests for HELP_REGISTRY."""

    def test_main_help_registered(self) -> None:
        """Should have main help registered."""
        assert () in HELP_REGISTRY

    def test_route_help_registered(self) -> None:
        """Should have route help registered."""
        assert ("route",) in HELP_REGISTRY

    def test_route_subcommands_registered(self) -> None:
        """Should have route subcommand help registered."""
        assert ("route", "enable") in HELP_REGISTRY
        assert ("route", "disable") in HELP_REGISTRY
        assert ("route", "add") in HELP_REGISTRY
        assert ("route", "remove") in HELP_REGISTRY

    def test_doctor_help_registered(self) -> None:
        """Should have doctor help registered."""
        assert ("doctor",) in HELP_REGISTRY


class TestHelpCLIIntegration:
    """Integration tests for help command."""

    def test_help_command(self) -> None:
        """pyspotproxy help should show main help."""
        result = subprocess.run(
            ["uv", "run", "pyspotproxy", "help"],
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0
        assert "pyspotproxy" in result.stdout
        assert "Usage" in result.stdout
        assert "Commands" in result.stdout

    def test_help_route_command(self) -> None:
        """pyspotproxy help route should show route help."""
        result = subprocess.run(
            ["uv", "run", "pyspotproxy", "help", "route"],
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0
        assert "route" in result.stdout.lower()
        assert "Commands" in result.stdout

    def test_help_route_add_command(self) -> None:
        """pyspotproxy help route add should show route add help."""
        result = subprocess.run(
            ["uv", "run", "pyspotproxy", "help", "route", "add"],
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0
        assert "add" in result.stdout.lower()

    def test_help_doctor_command(self) -> None:
        """pyspotproxy help doctor should show doctor help."""
        result = subprocess.run(
            ["uv", "run", "pyspotproxy", "help", "doctor"],
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0
        assert "doctor" in result.stdout.lower()

    def test_help_unknown_returns_nonzero(self) -> None:
        """pyspotproxy help nonexistent should return non-zero."""
        result = subprocess.run(
            ["uv", "run", "pyspotproxy", "help", "nonexistent"],
            capture_output=True,
            text=True,
        )
        assert result.returncode != 0

    def test_help_route_unknown_returns_nonzero(self) -> None:
        """pyspotproxy help route nonexistent should return non-zero."""
        result = subprocess.run(
            ["uv", "run", "pyspotproxy", "help", "route", "frobnicate"],
            capture_output=True,
            text=True,
        )
        assert result.returncode != 0
        assert "Unknown" in result.stdout or "Unknown" in result.stderr

    def test_route_minus_h_shows_help(self) -> None:
        """pyspotproxy route --help should show help."""
        result = subprocess.run(
            ["uv", "run", "pyspotproxy", "route", "--help"],
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0
        assert "route" in result.stdout.lower()

    def test_route_add_minus_h_shows_help(self) -> None:
        """pyspotproxy route add --help should show help."""
        result = subprocess.run(
            ["uv", "run", "pyspotproxy", "route", "add", "--help"],
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0
        assert "add" in result.stdout.lower()
