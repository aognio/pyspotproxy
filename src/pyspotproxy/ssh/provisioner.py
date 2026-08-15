import logging
import time

from fabric import Connection
from invoke.exceptions import UnexpectedExit

from ..config import SSHConfig
from .models import SSHStatus


_logger = logging.getLogger(__name__)


class SSHConnectionError(Exception):
    pass


class SSHTimeoutError(Exception):
    pass


class SSHProvisioner:
    def __init__(self, config: SSHConfig) -> None:
        self._config = config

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
        try:
            conn = self.connection(host)
            result = conn.run("echo pyspotproxy-ready", hide=True)
            _logger.debug("SSH connectivity check reachable=%s", result.ok)
            return SSHStatus(reachable=(result.ok))
        except Exception as exc:
            _logger.debug("SSH connectivity check failed: %s", exc)
            return SSHStatus(reachable=False)

    def wait_until_ready(self, host: str) -> None:
        timeout = self._config.ready_timeout
        retry_interval = self._config.retry_interval
        elapsed = 0
        _logger.debug(
            "Waiting up to %ss for SSH readiness host=%s retry_interval=%ss",
            timeout,
            host,
            retry_interval,
        )

        while elapsed < timeout:
            if self.test(host).reachable:
                return

            time.sleep(retry_interval)
            elapsed += retry_interval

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
