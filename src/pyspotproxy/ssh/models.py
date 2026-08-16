from dataclasses import dataclass


@dataclass(frozen=True)
class SSHStatus:
    reachable: bool
    exit_code: int | None = None
    stdout: str = ""
    stderr: str = ""
    elapsed: float | None = None
