from dataclasses import dataclass

import requests

from ..config import ProxyConfig, TunnelConfig


@dataclass(frozen=True)
class ProxyStatus:
    reachable: bool
    expected_ip: str | None
    observed_ip: str | None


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

        try:
            response = requests.get(
                self._proxy_config.check_url,
                proxies={"https": proxy_url, "http": proxy_url},
                timeout=self._proxy_config.check_timeout,
            )
            observed_ip = response.text.strip()
            reachable = True
        except requests.RequestException:
            observed_ip = None
            reachable = False

        return ProxyStatus(
            reachable=reachable,
            expected_ip=expected_public_ip,
            observed_ip=observed_ip,
        )
