"""Routing models and status types."""

from dataclasses import dataclass


@dataclass(frozen=True)
class UserStatus:
    """Status for a single routed user."""
    username: str
    uid: int
    persistent: bool


@dataclass(frozen=True)
class RoutingStatus:
    """Overall routing system status."""
    active: bool
    users: tuple[UserStatus, ...]
    ports: tuple[int, ...]
    redsocks_listening: bool
    socks_ready: bool
    policy: object | None = None
