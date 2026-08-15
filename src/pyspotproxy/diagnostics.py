"""Logging and safe diagnostic formatting for SpotProxy."""

from __future__ import annotations

import logging
import re
import shlex
import sys
from pathlib import Path
from typing import Iterable

from .runtime import get_runtime_paths


_LOGGER_PREFIX = "pyspotproxy"
_MAX_OUTPUT_LENGTH = 4000
_SECRET_NAMES = (
    "password",
    "passwd",
    "secret",
    "token",
    "authorization",
    "credential",
    "api_token",
    "api-key",
    "api_key",
    "client_secret",
)


def redact_text(value: str) -> str:
    """Redact common credential-bearing values from diagnostic text."""
    redacted = value
    lowered = redacted.lower()
    for marker in (
        "token=",
        "password=",
        "passwd=",
        "secret=",
        "authorization=",
        "api_key=",
        "api-key=",
        "client_secret=",
    ):
        start = lowered.find(marker)
        while start >= 0:
            value_start = start + len(marker)
            value_end = value_start
            while value_end < len(redacted) and not redacted[value_end].isspace():
                value_end += 1
            redacted = redacted[:value_start] + "<redacted>" + redacted[value_end:]
            lowered = redacted.lower()
            start = lowered.find(marker, value_start + len("<redacted>"))
    redacted = re.sub(
        r"(?i)authorization\s*:\s*(?:bearer\s+)?[^\s]+|bearer\s+[^\s]+",
        "Authorization: <redacted>",
        redacted,
    )
    return redacted


def redact_command(command: Iterable[str]) -> list[str]:
    """Return a command with values for credential-like options redacted."""
    result: list[str] = []
    redact_next = False
    for argument in command:
        if redact_next:
            result.append("<redacted>")
            redact_next = False
            continue
        lowered = argument.lower()
        if any(name in lowered for name in _SECRET_NAMES) and "=" not in argument:
            result.append(argument)
            redact_next = True
        elif any(name in lowered for name in _SECRET_NAMES) and "=" in argument:
            result.append(argument.split("=", 1)[0] + "=<redacted>")
        else:
            result.append(argument)
    return result


def format_command(command: Iterable[str]) -> str:
    """Format a command safely for a debug log."""
    return shlex.join(redact_command(command))


def truncate_output(value: str | None) -> str:
    """Keep subprocess diagnostics useful without flooding logs."""
    if not value:
        return ""
    value = redact_text(value.strip())
    if len(value) <= _MAX_OUTPUT_LENGTH:
        return value
    return value[:_MAX_OUTPUT_LENGTH] + "…<truncated>"


def log_subprocess_result(
    logger: logging.Logger,
    command: Iterable[str],
    returncode: int,
    stdout: str | None = None,
    stderr: str | None = None,
) -> None:
    """Log safe command results at debug level."""
    logger.debug("Executing: %s", format_command(command))
    logger.debug("Process exit code: %s", returncode)
    if stdout:
        logger.debug("stdout: %s", truncate_output(stdout))
    if stderr:
        logger.debug("stderr: %s", truncate_output(stderr))


def get_log_path() -> Path:
    """Return the per-user persistent diagnostic log path."""
    return get_runtime_paths().supervisor_log


def configure_logging(verbose: bool) -> Path:
    """Configure file diagnostics and optional verbose terminal diagnostics."""
    log_path = get_log_path()
    log_path.parent.mkdir(parents=True, exist_ok=True)

    logger = logging.getLogger(_LOGGER_PREFIX)
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)
    logger.propagate = False

    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()

    formatter = logging.Formatter(
        "%(asctime)s %(levelname)s %(name)s %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    file_handler = logging.FileHandler(log_path)
    file_handler.setLevel(logging.DEBUG if verbose else logging.INFO)
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)

    if verbose:
        stream_handler = logging.StreamHandler(sys.stderr)
        stream_handler.setLevel(logging.DEBUG)
        stream_handler.setFormatter(logging.Formatter("[debug] %(message)s"))
        logger.addHandler(stream_handler)

    return log_path


def disable_terminal_logging() -> None:
    """Remove terminal handlers before a daemon closes its standard streams."""
    logger = logging.getLogger(_LOGGER_PREFIX)
    for handler in list(logger.handlers):
        if isinstance(handler, logging.StreamHandler) and not isinstance(
            handler, logging.FileHandler
        ):
            logger.removeHandler(handler)
            handler.close()
