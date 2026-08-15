from dataclasses import dataclass


@dataclass(frozen=True)
class Instance:
    name: str
    status: str
    public_ip: str | None = None
