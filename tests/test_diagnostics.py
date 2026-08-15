"""Tests for verbose diagnostics and safe logging."""

import logging
from pathlib import Path

from pyspotproxy.cli.console import CLIConsole
from pyspotproxy.diagnostics import (
    configure_logging,
    format_command,
    redact_text,
)


def test_console_debug_is_hidden_by_default(capsys) -> None:
    console = CLIConsole(monochrome=True, animations=False)
    console.debug("hidden diagnostic")
    assert "hidden diagnostic" not in capsys.readouterr().out


def test_console_debug_is_visible_in_verbose_mode(capsys) -> None:
    console = CLIConsole(monochrome=True, animations=False, verbose=True)
    console.debug("visible diagnostic")
    output = capsys.readouterr().out
    assert "[debug] visible diagnostic" in output


def test_command_redaction_preserves_safe_paths() -> None:
    command = format_command(
        ["curl", "--token", "top-secret", "--key", "/home/user/.ssh/id_rsa"]
    )
    assert "top-secret" not in command
    assert "/home/user/.ssh/id_rsa" in command
    assert "<redacted>" in command


def test_text_redaction_handles_headers_and_assignments() -> None:
    value = "Authorization: Bearer abc123 token=xyz password=hunter2"
    redacted = redact_text(value)
    assert "abc123" not in redacted
    assert "xyz" not in redacted
    assert "hunter2" not in redacted
    assert redacted.count("<redacted>") == 3


def test_verbose_logging_writes_runtime_log(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    log_path = configure_logging(True)
    logger = logging.getLogger("pyspotproxy.test")
    logger.debug("diagnostic persisted")

    assert log_path == tmp_path / "pyspotproxy" / "pyspotproxy.log"
    assert "diagnostic persisted" in log_path.read_text()

    root_logger = logging.getLogger("pyspotproxy")
    for handler in list(root_logger.handlers):
        root_logger.removeHandler(handler)
        handler.close()
