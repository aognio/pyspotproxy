from dataclasses import dataclass


@dataclass(frozen=True)
class SSHStatus:
    reachable: bool
