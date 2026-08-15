"""Tests for verbose diagnostics and safe logging."""

import logging
from pathlib import Path

from pyspotproxy.cli.console import CLIConsole
from pyspotproxy.diagnostics import (
    configure_logging,
    format_command,
    log_subprocess_result,
    redact_text,
    timed,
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


def test_subprocess_diagnostics_include_elapsed_and_redacted_output(caplog) -> None:
    logger = logging.getLogger("pyspotproxy.test.subprocess")
    with caplog.at_level(logging.DEBUG, logger=logger.name):
        log_subprocess_result(
            logger,
            ["curl", "--token", "secret-value"],
            7,
            stderr="Authorization: Bearer hidden",
            elapsed=0.125,
        )

    text = caplog.text
    assert "exit code: 7" in text
    assert "elapsed: 0.125s" in text
    assert "secret-value" not in text
    assert "hidden" not in text


def test_timed_logs_failure_and_cause(caplog) -> None:
    logger = logging.getLogger("pyspotproxy.test.timed")
    with caplog.at_level(logging.DEBUG, logger=logger.name):
        try:
            with timed(logger, "demo"):
                try:
                    raise OSError("provider unavailable")
                except OSError as cause:
                    raise RuntimeError("reconciliation failed") from cause
        except RuntimeError:
            pass

    assert "operation_started name=demo" in caplog.text
    assert "operation_failed name=demo" in caplog.text
    assert "CAUSE operation=demo exception=OSError" in caplog.text
    assert "reconciliation failed" in caplog.text
