import re
import logging
import time
from dataclasses import dataclass

import requests

from ..config import ProxyConfig, TunnelConfig


IPV4_PATTERN = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")
_logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ProxyStatus:
    reachable: bool
    expected_ip: str | None
    observed_ip: str | None
    error: str | None = None


def _is_valid_ipv4(text: str) -> bool:
    """Check if text is a valid IPv4 address."""
    if not IPV4_PATTERN.match(text):
        return False
    parts = text.split(".")
    return all(0 <= int(part) <= 255 for part in parts)


class ProxyChecker:
    def __init__(
        self,
        proxy_config: ProxyConfig,
        tunnel_config: TunnelConfig,
    ) -> None:
        self._proxy_config = proxy_config
        self._tunnel_config = tunnel_config

    def check(self, expected_public_ip: str) -> ProxyStatus:
        proxy_url = (
            f"socks5h://{self._tunnel_config.bind_host}:"
            f"{self._tunnel_config.bind_port}"
        )
        _logger.debug("Checking proxy through %s", proxy_url)
        _logger.debug("Check URL: %s expected_exit_ip=%s", self._proxy_config.check_url, expected_public_ip)
        started = time.monotonic()

        try:
            response = requests.get(
                self._proxy_config.check_url,
                proxies={"https": proxy_url, "http": proxy_url},
                timeout=self._proxy_config.check_timeout,
            )
            response.raise_for_status()
            observed_ip = response.text.strip()
            _logger.debug(
                "Proxy response status=%s observed_exit_ip=%s latency=%.3fs",
                response.status_code,
                observed_ip,
                time.monotonic() - started,
            )

            if not _is_valid_ipv4(observed_ip):
                return ProxyStatus(
                    reachable=False,
                    expected_ip=expected_public_ip,
                    observed_ip=observed_ip,
                    error="Response is not a valid IPv4 address",
                )

            reachable = True
        except requests.HTTPError as exc:
            _logger.debug(
                "Proxy HTTP failure status=%s latency=%.3fs exception=%s",
                exc.response.status_code if exc.response is not None else "unknown",
                time.monotonic() - started,
                exc,
            )
            return ProxyStatus(
                reachable=False,
                expected_ip=expected_public_ip,
                observed_ip=None,
                error=f"HTTP {exc.response.status_code}: {exc.request}",
            )
        except requests.RequestException as exc:
            _logger.debug(
                "Proxy request failure latency=%.3fs exception=%s",
                time.monotonic() - started,
                exc,
            )
            return ProxyStatus(
                reachable=False,
                expected_ip=expected_public_ip,
                observed_ip=None,
                error=str(exc),
            )

        return ProxyStatus(
            reachable=reachable,
            expected_ip=expected_public_ip,
            observed_ip=observed_ip,
        )
