"""nftables router for transparent proxying."""

import pwd
import logging
import subprocess

from ..diagnostics import format_command, truncate_output


_logger = logging.getLogger(__name__)


class NftablesError(Exception):
    """Exception raised for nftables operations failures."""
    pass


class SubprocessTimeout(NftablesError):
    """Exception raised when nft subprocess times out."""
    pass


class NftablesRouter:
    """Manages nftables rules for transparent proxying by UID."""

    TABLE_NAME = "pyspotproxy"
    SET_NAME = "routed_users"
    CHAIN_NAME = "output"
    NFT_TIMEOUT = 10

    def __init__(self) -> None:
        pass

    def _run(
        self,
        args: list[str],
        check: bool = True,
        input_text: str | None = None,
    ) -> subprocess.CompletedProcess:
        """Run nft command with sudo -n (non-interactive)."""
        cmd = ["sudo", "-n", "nft"] + args
        _logger.debug("Executing: %s", format_command(cmd))
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=check,
            input=input_text,
            timeout=self.NFT_TIMEOUT,
        )
        _logger.debug(
            "nft exit code=%s stdout=%s stderr=%s",
            result.returncode,
            truncate_output(result.stdout),
            truncate_output(result.stderr),
        )
        return result

    def _get_uid(self, username: str) -> int:
        """Resolve username to UID."""
        try:
            return pwd.getpwnam(username).pw_uid
        except KeyError:
            raise ValueError(f"Local user '{username}' does not exist")

    def _get_username(self, uid: int) -> str | None:
        """Resolve UID to username."""
        try:
            return pwd.getpwuid(uid).pw_name
        except KeyError:
            return None

    def table_exists(self) -> bool:
        """Check if the SpotProxy table exists."""
        try:
            result = self._run(["list", "table", "ip", self.TABLE_NAME], check=False)
            exists = result.returncode == 0
            _logger.debug("nftables table %s exists=%s", self.TABLE_NAME, exists)
            return exists
        except subprocess.TimeoutExpired:
            return False

    def set_exists(self) -> bool:
        """Check if the routed_users set exists."""
        if not self.table_exists():
            return False
        try:
            result = self._run(
                ["list", "set", "ip", self.TABLE_NAME, self.SET_NAME],
                check=False,
            )
            exists = result.returncode == 0
            _logger.debug("nftables set %s exists=%s", self.SET_NAME, exists)
            return exists
        except subprocess.TimeoutExpired:
            return False

    def _generate_ruleset(
        self,
        uids: list[int],
        ports: list[int],
        redsocks_port: int,
    ) -> str:
        """Generate nftables ruleset script."""
        ports_str = ", ".join(str(p) for p in ports)

        elements_section = ""
        if uids:
            uids_str = ", ".join(str(u) for u in uids)
            elements_section = f"\n        elements = {{ {uids_str} }}"
        
        return f"""table ip {self.TABLE_NAME} {{
    set {self.SET_NAME} {{
        type uid
{elements_section}
    }}

    chain {self.CHAIN_NAME} {{
        type nat hook output priority dstnat; policy accept;
        meta skuid @{self.SET_NAME} ip daddr != 127.0.0.0/8 tcp dport {{ {ports_str} }} redirect to :{redsocks_port}
    }}
}}"""

    def enable(self, uids: list[int], ports: list[int], redsocks_port: int = 12345) -> None:
        """Enable transparent routing with given UIDs and ports.
        
        Args:
            uids: List of UIDs to route
            ports: List of TCP destination ports to intercept
            redsocks_port: Local redsocks redirect port
        """
        script = self._generate_ruleset(uids, ports, redsocks_port)
        _logger.debug(
            "Reconciling nftables users=%s ports=%s redsocks_port=%s",
            uids,
            ports,
            redsocks_port,
        )
        _logger.debug("Applying nftables transaction:\n%s", script)

        try:
            validate_result = subprocess.run(
                ["sudo", "-n", "nft", "-c", "-f", "-"],
                input=script,
                capture_output=True,
                text=True,
                timeout=self.NFT_TIMEOUT,
            )
            _logger.debug(
                "nft validation exit code=%s stderr=%s",
                validate_result.returncode,
                truncate_output(validate_result.stderr),
            )
            if validate_result.returncode != 0:
                raise NftablesError(f"nft validation failed:\n\n{validate_result.stderr}")

            apply_result = subprocess.run(
                ["sudo", "-n", "nft", "-f", "-"],
                input=script,
                capture_output=True,
                text=True,
                timeout=self.NFT_TIMEOUT,
            )
            _logger.debug(
                "nft apply exit code=%s stderr=%s",
                apply_result.returncode,
                truncate_output(apply_result.stderr),
            )
            if apply_result.returncode != 0:
                raise NftablesError(f"nft apply failed:\n\n{apply_result.stderr}")

        except subprocess.TimeoutExpired:
            raise SubprocessTimeout(f"nft command timed out after {self.NFT_TIMEOUT} seconds")
        except NftablesError:
            raise
        except Exception as e:
            raise NftablesError(f"Failed to enable routing: {e}")

    def disable(self) -> None:
        """Disable transparent routing by removing the table."""
        try:
            self._run(["delete", "table", "ip", self.TABLE_NAME], check=False)
        except subprocess.CalledProcessError:
            pass
        except subprocess.TimeoutExpired:
            pass

    def is_active(self) -> bool:
        """Check if routing is currently active (table and set exist)."""
        return self.table_exists() and self.set_exists()

    def add_user(self, username: str, ephemeral: bool = False) -> int:
        """Add a user to the routed set. Returns the UID.
        
        Args:
            username: Username to add
            ephemeral: If True, only add to runtime nftables (fail if not active)
                      If False, add to runtime if active
        """
        uid = self._get_uid(username)
        
        if not self.is_active() and not ephemeral:
            return uid

        if not self.is_active() and ephemeral:
            raise NftablesError("Routing is not active. Ephemeral users require an active routing session. Run: pyspotproxy route enable")

        try:
            self._run([
                "add", "element", "ip", self.TABLE_NAME,
                self.SET_NAME, f"{{ {uid} }}"
            ])
        except subprocess.CalledProcessError as e:
            raise NftablesError(f"Failed to add user: {e.stderr}")
        except subprocess.TimeoutExpired:
            raise SubprocessTimeout(f"nft command timed out after {self.NFT_TIMEOUT} seconds")
        
        return uid

    def remove_user(self, username: str) -> int:
        """Remove a user from the routed set. Returns the UID."""
        uid = self._get_uid(username)
        if self.is_active():
            try:
                self._run([
                    "delete", "element", "ip", self.TABLE_NAME,
                    self.SET_NAME, f"{{ {uid} }}"
                ], check=False)
            except subprocess.TimeoutExpired:
                pass
        return uid

    def get_runtime_uids(self) -> list[int]:
        """Get UIDs currently in the routed set."""
        if not self.set_exists():
            return []
        try:
            result = self._run(
                ["list", "set", "ip", self.TABLE_NAME, self.SET_NAME],
                check=False,
            )
            output = result.stdout
            uids = []
            for line in output.split("\n"):
                line = line.strip()
                if not line:
                    continue
                if line.startswith("table") or line.startswith("set"):
                    continue
                if line.startswith("}"):
                    continue
                if line.startswith("type") or line.startswith("flags"):
                    continue
                clean = line.rstrip(",").rstrip("}")
                for token in clean.split():
                    token = token.strip(",").strip()
                    if token.isdigit():
                        uids.append(int(token))
            return uids
        except subprocess.CalledProcessError:
            return []
        except subprocess.TimeoutExpired:
            return []

    def get_runtime_users(self) -> list[tuple[str, int]]:
        """Get (username, uid) tuples for runtime routed users."""
        uids = self.get_runtime_uids()
        result = []
        for uid in uids:
            username = self._get_username(uid)
            if username:
                result.append((username, uid))
        return result
