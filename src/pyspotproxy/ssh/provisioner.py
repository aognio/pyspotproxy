import time

from fabric import Connection
from invoke.exceptions import UnexpectedExit

from ..config import SSHConfig
from .models import SSHStatus


class SSHConnectionError(Exception):
    pass


class SSHTimeoutError(Exception):
    pass


class SSHProvisioner:
    def __init__(self, config: SSHConfig) -> None:
        self._config = config

    def connection(self, host: str) -> Connection:
        return Connection(
            host=host,
            user=self._config.username,
            port=self._config.port,
            connect_kwargs={
                "key_filename": str(self._config.private_key),
            },
        )

    def test(self, host: str) -> SSHStatus:
        try:
            conn = self.connection(host)
            result = conn.run("echo pyspotproxy-ready", hide=True)
            return SSHStatus(reachable=(result.ok))
        except Exception:
            return SSHStatus(reachable=False)

    def wait_until_ready(self, host: str) -> None:
        timeout = self._config.ready_timeout
        retry_interval = self._config.retry_interval
        elapsed = 0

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
