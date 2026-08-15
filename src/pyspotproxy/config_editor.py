"""Configuration editor for persistent TOML mutations."""

from pathlib import Path

import tomlkit


class ConfigEditor:
    """Handles persistent configuration mutations using tomlkit."""

    def __init__(self, path: str | Path) -> None:
        self._path = Path(path)
        self._doc: tomlkit.TOMLDocument | None = None

    def _load(self) -> tomlkit.TOMLDocument:
        """Load the configuration file."""
        if self._doc is None:
            with self._path.open("r") as f:
                self._doc = tomlkit.load(f)
        return self._doc

    def _save(self) -> None:
        """Save the configuration file."""
        if self._doc is None:
            return
        with self._path.open("w") as f:
            f.write(self._doc.as_string())

    def add_routing_user(self, username: str) -> bool:
        """Add a user to the routing.users list.
        
        Returns True if the user was added, False if already present.
        """
        doc = self._load()

        if "routing" not in doc:
            doc["routing"] = {"users": []}

        users = doc["routing"].get("users", tomlkit.array())
        if not isinstance(users, tomlkit.items.Array):
            users = tomlkit.array(users)

        if username not in users:
            users.append(username)
            doc["routing"]["users"] = users
            self._save()
            return True
        return False

    def remove_routing_user(self, username: str) -> bool:
        """Remove a user from the routing.users list.
        
        Returns True if the user was removed, False if not present.
        """
        doc = self._load()

        if "routing" not in doc:
            return False

        users = doc["routing"].get("users", tomlkit.array())
        if not isinstance(users, tomlkit.items.Array):
            return False

        if username in users:
            idx = list(users).index(username)
            del users[idx]
            doc["routing"]["users"] = users
            self._save()
            return True
        return False

    def get_routing_users(self) -> list[str]:
        """Get the current routing users list."""
        doc = self._load()
        if "routing" not in doc:
            return []
        users = doc["routing"].get("users", [])
        return list(users)
