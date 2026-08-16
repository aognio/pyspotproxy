import logging
import subprocess
import time
from time import monotonic

from fabric import Connection
from invoke.exceptions import UnexpectedExit

from ..config import SSHConfig
from ..diagnostics import format_command, truncate_output
from .hostkeys import SSHHostKeyManager
from .models import SSHStatus


_logger = logging.getLogger(__name__)


class SSHConnectionError(Exception):
    pass


class SSHTimeoutError(Exception):
    pass


class SSHProvisioner:
    def __init__(self, config: SSHConfig) -> None:
        self._config = config
        self._host_keys = SSHHostKeyManager(config)

    def connection(self, host: str) -> Connection:
        _logger.debug(
            "Preparing SSH connection user=%s host=%s port=%s key=%s",
            self._config.username,
            host,
            self._config.port,
            self._config.private_key,
        )
        return Connection(
            host=host,
            user=self._config.username,
            port=self._config.port,
            connect_kwargs={
                "key_filename": str(self._config.private_key),
            },
        )

    def test(self, host: str) -> SSHStatus:
        _logger.debug("Checking SSH connectivity to %s@%s", self._config.username, host)
        command = self._host_keys.connection_command(host, "echo pyspotproxy-ready")
        _logger.debug("Executing: %s", format_command(command))
        started = monotonic()
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                check=False,
                timeout=self._config.probe_timeout,
            )
            elapsed = monotonic() - started
            _logger.debug(
                "SSH connectivity exit_code=%s elapsed=%.3fs stdout=%s stderr=%s",
                result.returncode,
                elapsed,
                truncate_output(result.stdout),
                truncate_output(result.stderr),
            )
            return SSHStatus(
                reachable=result.returncode == 0,
                exit_code=result.returncode,
                stdout=truncate_output(result.stdout),
                stderr=truncate_output(result.stderr),
                elapsed=elapsed,
            )
        except subprocess.TimeoutExpired as exc:
            _logger.debug("SSH connectivity timed out: %s", exc)
            return SSHStatus(
                reachable=False,
                stderr=str(exc),
                elapsed=monotonic() - started,
            )

    def prepare_for_vm(
        self,
        host: str,
        *,
        replacement: bool,
        previous_identity: str | None,
        current_identity: str | None,
    ) -> None:
        """Remove known_hosts state only after a confirmed VM replacement."""
        _logger.debug(
            "SSH VM identity previous=%s current=%s replacement=%s",
            previous_identity or "<none>", current_identity or "<none>", replacement,
        )
        if replacement:
            self._host_keys.remove_stale_entry(
                host,
                reason=f"VM identity changed from {previous_identity} to {current_identity}",
            )
        else:
            _logger.debug("VM identity unchanged; preserving existing known_hosts entry")

    def wait_until_ready(self, host: str) -> None:
        timeout = self._config.ready_timeout
        retry_interval = self._config.retry_interval
        started = monotonic()
        elapsed = 0.0
        attempt = 0
        _logger.debug(
            "Waiting up to %ss for SSH readiness host=%s retry_interval=%ss",
            timeout,
            host,
            retry_interval,
        )

        while elapsed < timeout:
            attempt += 1
            attempt_started = monotonic()
            status = self.test(host)
            if status.reachable:
                _logger.debug(
                    "SSH readiness attempt=%s result=ready probe_elapsed=%.2fs total_elapsed=%.2fs",
                    attempt, status.elapsed or (monotonic() - attempt_started), monotonic() - started,
                )
                return
            stderr = (status.stderr or "").lower()
            if "refused" in stderr:
                result = "refused"
            elif "timed out" in stderr or "timeout" in stderr:
                result = "timeout"
            elif "host key" in stderr or "known_hosts" in stderr:
                result = "host-key"
            elif "permission denied" in stderr or "authentication" in stderr:
                result = "authentication"
            else:
                result = "other"
            elapsed = monotonic() - started
            _logger.debug(
                "SSH readiness attempt=%s result=%s probe_elapsed=%.2fs total_elapsed=%.2fs stderr=%s",
                attempt, result, status.elapsed or 0.0, elapsed, status.stderr or "<empty>",
            )
            if elapsed >= timeout:
                break
            time.sleep(min(retry_interval, timeout - elapsed))

        raise SSHTimeoutError(
            f"SSH not ready on {host} after {timeout} seconds"
        )

    def provision(self, host: str) -> None:
        conn = self.connection(host)

        commands = [
            "sudo apt-get update",
            "sudo apt-get install -y openssh-server",
            "sudo systemctl enable --now ssh",
        ]

        for cmd in commands:
            try:
                conn.run(cmd, hide=True)
            except UnexpectedExit as e:
                raise SSHConnectionError(
                    f"Provisioning command failed: {cmd}"
                ) from e
