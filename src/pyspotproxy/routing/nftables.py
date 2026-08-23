"""nftables router for transparent proxying."""

import pwd
import logging
import subprocess
from dataclasses import dataclass

from ..diagnostics import format_command, truncate_output
from ..runtime_options import PrivilegeUnavailable, PrivilegedRunner


_logger = logging.getLogger(__name__)


class NftablesError(Exception):
    """Exception raised for nftables operations failures."""
    pass


class SubprocessTimeout(NftablesError):
    """Exception raised when nft subprocess times out."""
    pass


@dataclass(frozen=True)
class RoutingPolicyInspection:
    """Read-only inspection of the complete v0.1 web routing policy."""

    active: bool
    ipv4_web_proxy: bool
    quic_blocked: bool
    ipv6_blocked: bool
    dns_direct: bool = True
    missing: tuple[str, ...] = ()

    @property
    def healthy(self) -> bool:
        return self.ipv4_web_proxy and self.quic_blocked and self.ipv6_blocked


class NftablesRouter:
    """Manages nftables rules for transparent proxying by UID."""

    TABLE_NAME = "pyspotproxy"
    SET_NAME = "routed_users"
    CHAIN_NAME = "output"
    LEAK_TABLE_V4 = "pyspotproxy_leak"
    LEAK_TABLE_V6 = "pyspotproxy_leak"
    LEAK_CHAIN_NAME = "output_filter"
    QUIC_PORT = 443
    NFT_TIMEOUT = 10

    def __init__(self, allow_sudo: bool = True) -> None:
        self._privileged = PrivilegedRunner(allow_sudo=allow_sudo)

    def _run(
        self,
        args: list[str],
        check: bool = True,
        input_text: str | None = None,
    ) -> subprocess.CompletedProcess:
        """Run nft command with sudo -n (non-interactive)."""
        cmd = self._privileged.command(["nft", *args])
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
        proxy_available: bool = True,
    ) -> str:
        """Generate nftables ruleset script."""
        ports_str = ", ".join(str(p) for p in ports)

        elements_section = ""
        if uids:
            uids_str = ", ".join(str(u) for u in uids)
            elements_section = f"\n        elements = {{ {uids_str} }}"
        
        web_action = (
            f"meta skuid @{self.SET_NAME} ip daddr != 127.0.0.0/8 tcp dport {{ {ports_str} }} redirect to :{redsocks_port}"
            if proxy_available else ""
        )
        fail_closed_action = "" if proxy_available else f"meta skuid @{self.SET_NAME} ip daddr != 127.0.0.0/8 tcp dport {{ {ports_str} }} reject with tcp reset\n        "
        return f"""destroy table ip {self.TABLE_NAME}
destroy table ip {self.LEAK_TABLE_V4}
destroy table ip6 {self.LEAK_TABLE_V6}

table ip {self.TABLE_NAME} {{
    set {self.SET_NAME} {{
        type uid
{elements_section}
    }}

    chain {self.CHAIN_NAME} {{
        type nat hook output priority dstnat; policy accept;
        {web_action}
    }}
}}

table ip {self.LEAK_TABLE_V4} {{
    set {self.SET_NAME} {{
        type uid
{elements_section}
    }}

    chain {self.LEAK_CHAIN_NAME} {{
        type filter hook output priority filter; policy accept;
        {fail_closed_action}meta skuid @{self.SET_NAME} ip daddr != 127.0.0.0/8 udp dport {self.QUIC_PORT} reject with icmp type port-unreachable
    }}
}}

table ip6 {self.LEAK_TABLE_V6} {{
    set {self.SET_NAME} {{
        type uid
{elements_section}
    }}

    chain {self.LEAK_CHAIN_NAME} {{
        type filter hook output priority filter; policy accept;
        meta skuid @{self.SET_NAME} ip6 daddr != ::1 reject with icmpv6 type admin-prohibited
    }}
}}"""

    def enable(self, uids: list[int], ports: list[int], redsocks_port: int = 12345, proxy_available: bool = True) -> None:
        """Enable transparent routing with given UIDs and ports.
        
        Args:
            uids: List of UIDs to route
            ports: List of TCP destination ports to intercept
            redsocks_port: Local redsocks redirect port
        """
        script = self._generate_ruleset(uids, ports, redsocks_port, proxy_available)
        _logger.debug(
            "Reconciling nftables users=%s ports=%s redsocks_port=%s proxy_available=%s",
            uids,
            ports,
            redsocks_port,
            proxy_available,
        )
        _logger.debug("Applying nftables transaction:\n%s", script)

        try:
            validate_result = self._privileged.run(
                ["nft", "-c", "-f", "-"],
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

            apply_result = self._privileged.run(
                ["nft", "-f", "-"],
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
        except PrivilegeUnavailable as exc:
            raise NftablesError(str(exc)) from exc
        except Exception as e:
            raise NftablesError(f"Failed to enable routing: {e}")

    def disable(self) -> None:
        """Disable transparent routing and its fail-closed protections."""
        try:
            self._run(["delete", "table", "ip", self.TABLE_NAME], check=False)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            pass
        # Keep the legacy primary-table operation as the first command while
        # removing the two additional PySpotProxy-owned protection tables.
        for family, table in (("ip", self.LEAK_TABLE_V4), ("ip6", self.LEAK_TABLE_V6)):
            try:
                self._privileged.run(
                    ["nft", "delete", "table", family, table],
                    capture_output=True, text=True, check=False, timeout=self.NFT_TIMEOUT,
                )
            except (subprocess.TimeoutExpired, OSError):
                pass

    def _list_table(self, family: str, table: str) -> str:
        try:
            result = self._run(["list", "table", family, table], check=False)
        except subprocess.TimeoutExpired:
            return ""
        return result.stdout if result.returncode == 0 else ""

    def inspect_policy(
        self,
        ports: list[int] | tuple[int, ...],
        redsocks_port: int,
    ) -> RoutingPolicyInspection:
        """Inspect actual owned nftables rules without changing them."""
        nat = self._list_table("ip", self.TABLE_NAME)
        leak_v4 = self._list_table("ip", self.LEAK_TABLE_V4)
        leak_v6 = self._list_table("ip6", self.LEAK_TABLE_V6)
        port_text = ", ".join(str(port) for port in ports)
        ipv4_web_proxy = (
            bool(nat)
            and "meta skuid @routed_users" in nat
            and f"tcp dport {{ {port_text} }}" in nat
            and f"redirect to :{redsocks_port}" in nat
        )
        quic_blocked = (
            bool(leak_v4)
            and "meta skuid @routed_users" in leak_v4
            and "udp dport 443" in leak_v4
            and ("reject" in leak_v4 or "drop" in leak_v4)
        )
        ipv6_blocked = (
            bool(leak_v6)
            and "meta skuid @routed_users" in leak_v6
            and ("reject" in leak_v6 or "drop" in leak_v6)
        )
        missing = tuple(
            label for label, present in (
                ("IPv4 TCP 80/443 proxy", ipv4_web_proxy),
                ("UDP 443 QUIC protection", quic_blocked),
                ("IPv6 leak protection", ipv6_blocked),
            ) if not present
        )
        return RoutingPolicyInspection(
            active=bool(nat or leak_v4 or leak_v6),
            ipv4_web_proxy=ipv4_web_proxy,
            quic_blocked=quic_blocked,
            ipv6_blocked=ipv6_blocked,
            missing=missing,
        )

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
