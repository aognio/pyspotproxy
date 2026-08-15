from dataclasses import dataclass


@dataclass(frozen=True)
class Instance:
    name: str
    status: str
    public_ip: str | None = None
    instance_id: str | None = None


@dataclass(frozen=True)
class HealthStatus:
    exists: bool
    running: bool
    public_ip: str | None = None
