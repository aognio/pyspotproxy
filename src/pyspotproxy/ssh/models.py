from dataclasses import dataclass
from enum import StrEnum


class SSHProbeClassification(StrEnum):
    READY = "READY"
    CONNECTION_REFUSED = "CONNECTION_REFUSED"
    CONNECTION_TIMEOUT = "CONNECTION_TIMEOUT"
    NETWORK_UNREACHABLE = "NETWORK_UNREACHABLE"
    HOST_KEY_CHANGED = "HOST_KEY_CHANGED"
    HOST_KEY_UNKNOWN = "HOST_KEY_UNKNOWN"
    AUTHENTICATION_FAILED = "AUTHENTICATION_FAILED"
    PROCESS_TIMEOUT = "PROCESS_TIMEOUT"
    SSH_ERROR = "SSH_ERROR"


@dataclass(frozen=True)
class SSHStatus:
    reachable: bool
    exit_code: int | None = None
    stdout: str = ""
    stderr: str = ""
    elapsed: float | None = None
    classification: SSHProbeClassification = SSHProbeClassification.SSH_ERROR
    ready: bool | None = None
    host: str | None = None
    attempt: int | None = None

    def __post_init__(self) -> None:
        if self.ready is None:
            object.__setattr__(self, "ready", self.reachable)
        if self.classification == SSHProbeClassification.SSH_ERROR and self.ready:
            object.__setattr__(self, "classification", SSHProbeClassification.READY)
