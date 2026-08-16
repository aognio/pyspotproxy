import logging
import subprocess
import time
from time import monotonic

from fabric import Connection
from invoke.exceptions import UnexpectedExit

from ..config import SSHConfig
from ..diagnostics import format_command, truncate_output
from .hostkeys import SSHHostKeyManager, decide_host_key_repair
from .models import SSHProbeClassification, SSHStatus


_logger = logging.getLogger(__name__)
SSH_EXPECTED_READY_SECONDS = 30


class SSHConnectionError(Exception):
    pass


class SSHTimeoutError(Exception):
    pass


class SSHReadinessError(Exception):
    pass


def classify_ssh_failure(
    stderr: str,
    *,
    exit_code: int | None = None,
    process_timed_out: bool = False,
) -> SSHProbeClassification:
    text = stderr.lower()
    if process_timed_out:
        return SSHProbeClassification.PROCESS_TIMEOUT
    if "remote host identification has changed" in text or "host key verification failed" in text:
        return SSHProbeClassification.HOST_KEY_CHANGED
    if "permission denied" in text and ("publickey" in text or "authentication" in text):
        return SSHProbeClassification.AUTHENTICATION_FAILED
    if "connection refused" in text:
        return SSHProbeClassification.CONNECTION_REFUSED
    if "connection timed out" in text or "operation timed out" in text:
        return SSHProbeClassification.CONNECTION_TIMEOUT
    if "no route to host" in text or "network is unreachable" in text:
        return SSHProbeClassification.NETWORK_UNREACHABLE
    if (
        "can't be established" in text
        or "no matching host key type" in text
        or "host key is known" in text
    ):
        return SSHProbeClassification.HOST_KEY_UNKNOWN
    return SSHProbeClassification.SSH_ERROR


class SSHProvisioner:
    def __init__(self, config: SSHConfig) -> None:
        self._config = config
        self._host_keys = SSHHostKeyManager(config)

    @property
    def host_keys(self) -> SSHHostKeyManager:
        return self._host_keys

    def connection(self, host: str) -> Connection:
        return Connection(
            host=host,
            user=self._config.username,
            port=self._config.port,
            connect_kwargs={"key_filename": str(self._config.private_key)},
        )

    def test(self, host: str, *, read_only: bool = False) -> SSHStatus:
        command = self._host_keys.connection_command(
            host, "printf 'pyspotproxy-ready\\n'", read_only=read_only
        )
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
            stdout = result.stdout or ""
            stderr = result.stderr or ""
            ready = result.returncode == 0 and stdout.strip() == "pyspotproxy-ready"
            classification = (
                SSHProbeClassification.READY
                if ready
                else classify_ssh_failure(stderr, exit_code=result.returncode)
            )
            _logger.debug(
                "SSH probe exit_code=%s elapsed=%.3fs classification=%s stdout=%s stderr=%s",
                result.returncode, elapsed, classification,
                truncate_output(stdout), truncate_output(stderr),
            )
            return SSHStatus(
                reachable=ready,
                exit_code=result.returncode,
                stdout=truncate_output(stdout),
                stderr=truncate_output(stderr),
                elapsed=elapsed,
                classification=classification,
                ready=ready,
                host=host,
            )
        except subprocess.TimeoutExpired as exc:
            elapsed = monotonic() - started
            _logger.debug("SSH probe process timeout elapsed=%.3fs", elapsed)
            return SSHStatus(
                reachable=False,
                stderr=str(exc),
                elapsed=elapsed,
                classification=SSHProbeClassification.PROCESS_TIMEOUT,
                ready=False,
                host=host,
            )

    def prepare_for_vm(
        self,
        host: str,
        *,
        replacement: bool,
        previous_identity: str | None,
        current_identity: str | None,
    ) -> None:
        _logger.debug(
            "VM identity status=%s instance_id=%s assigned_ip=%s",
            "NEW" if replacement else "UNCHANGED",
            current_identity or "<none>", host,
        )
        identity_status = "UNCHANGED"
        if replacement:
            identity_status = (
                "REPLACED"
                if previous_identity and current_identity and previous_identity != current_identity
                else "NEW"
            )
        decision = decide_host_key_repair(
            host,
            vm_identity_classification=identity_status,
            current_instance_id=current_identity,
            previous_instance_id=previous_identity,
        )
        if decision.required:
            _logger.debug("New VM may reuse an existing cloud IP; reconciling known_hosts")
            self._host_keys.repair(decision)
        else:
            _logger.debug("VM identity unchanged; preserving existing known_hosts entry")

    def wait_until_ready(self, host: str) -> SSHStatus:
        timeout = self._config.ready_timeout
        retry_interval = self._config.retry_interval
        started = monotonic()
        elapsed = 0.0
        attempt = 0
        last_status: SSHStatus | None = None
        _logger.debug(
            "SSH readiness started host=%s expected=%ss maximum=%ss retry_interval=%ss",
            host, min(timeout, SSH_EXPECTED_READY_SECONDS), timeout, retry_interval,
        )

        while elapsed < timeout:
            attempt += 1
            probe = self.test(host)
            status = SSHStatus(
                reachable=probe.reachable,
                exit_code=probe.exit_code,
                stdout=probe.stdout,
                stderr=probe.stderr,
                elapsed=probe.elapsed,
                classification=probe.classification,
                ready=probe.ready,
                host=host,
                attempt=attempt,
            )
            last_status = status
            _logger.debug(
                "SSH readiness attempt=%s classification=%s exit_code=%s elapsed=%.2fs",
                attempt, status.classification, status.exit_code, status.elapsed or 0.0,
            )
            if status.ready:
                _logger.debug("SSH ready attempts=%s elapsed=%.2fs", attempt, monotonic() - started)
                return status
            if status.classification == SSHProbeClassification.AUTHENTICATION_FAILED:
                raise SSHReadinessError(
                    f"SSH authentication failed on {host}: {status.stderr.strip()}"
                )
            if status.classification == SSHProbeClassification.HOST_KEY_CHANGED:
                raise SSHReadinessError(
                    f"SSH host identity unexpectedly changed on {host}; refusing automatic host-key replacement"
                )
            elapsed = monotonic() - started
            if elapsed >= timeout:
                break
            _logger.debug("Retrying SSH readiness in %ss", retry_interval)
            time.sleep(min(retry_interval, timeout - elapsed))

        classification = last_status.classification.value if last_status else "NO_PROBE"
        detail = f"; {last_status.stderr.strip()}" if last_status and last_status.stderr else ""
        raise SSHTimeoutError(
            f"SSH did not become ready on {host} after {timeout} seconds; "
            f"attempts={attempt} last_result={classification}{detail}"
        )

    def provision(self, host: str) -> None:
        conn = self.connection(host)
        for command in (
            "sudo apt-get update",
            "sudo apt-get install -y openssh-server",
            "sudo systemctl enable --now ssh",
        ):
            try:
                conn.run(command, hide=True)
            except UnexpectedExit as exc:
                raise SSHConnectionError(
                    f"Provisioning command failed: {command}"
                ) from exc
