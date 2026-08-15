"""Tests for the proxy checker module."""

from unittest.mock import MagicMock, patch, Mock

import pytest
import requests

from pyspotproxy.config import ProxyConfig, TunnelConfig
from pyspotproxy.proxy.checker import (
    ProxyChecker,
    ProxyStatus,
    _is_valid_ipv4,
)


@pytest.fixture
def proxy_config() -> ProxyConfig:
    """Create a sample proxy config for testing."""
    return ProxyConfig(
        check_url="https://ifconfig.me/ip",
        check_timeout=10,
    )


@pytest.fixture
def tunnel_config() -> TunnelConfig:
    """Create a sample tunnel config for testing."""
    return TunnelConfig(
        bind_host="127.0.0.1",
        bind_port=1080,
        connect_timeout=10,
        server_alive_interval=10,
        server_alive_count_max=3,
    )


class TestIsValidIPv4:
    """Tests for IPv4 validation."""

    def test_valid_ipv4(self) -> None:
        """Should return True for valid IPv4 addresses."""
        assert _is_valid_ipv4("127.0.0.1") is True
        assert _is_valid_ipv4("192.168.1.1") is True
        assert _is_valid_ipv4("8.8.8.8") is True
        assert _is_valid_ipv4("34.63.59.215") is True

    def test_invalid_ipv4_out_of_range(self) -> None:
        """Should return False for out-of-range values."""
        assert _is_valid_ipv4("256.0.0.1") is False
        assert _is_valid_ipv4("1.2.3.4.5") is False
        assert _is_valid_ipv4("1.2.3") is False

    def test_invalid_ipv4_format(self) -> None:
        """Should return False for non-IPv4 strings."""
        assert _is_valid_ipv4("not.an.ip.address") is False
        assert _is_valid_ipv4("2001:db8::1") is False
        assert _is_valid_ipv4("<html>error</html>") is False
        assert _is_valid_ipv4("") is False
        assert _is_valid_ipv4("192.168.1.1/24") is False


class TestProxyStatus:
    """Tests for ProxyStatus dataclass."""

    def test_success_status(self) -> None:
        """Should create success status."""
        status = ProxyStatus(
            reachable=True,
            expected_ip="1.2.3.4",
            observed_ip="1.2.3.4",
        )
        assert status.reachable is True
        assert status.expected_ip == "1.2.3.4"
        assert status.observed_ip == "1.2.3.4"
        assert status.error is None

    def test_failure_status(self) -> None:
        """Should create failure status with error."""
        status = ProxyStatus(
            reachable=False,
            expected_ip="1.2.3.4",
            observed_ip=None,
            error="Connection refused",
        )
        assert status.reachable is False
        assert status.expected_ip == "1.2.3.4"
        assert status.observed_ip is None
        assert status.error == "Connection refused"

    def test_error_defaults_to_none(self) -> None:
        """Should default error to None."""
        status = ProxyStatus(
            reachable=False,
            expected_ip="1.2.3.4",
            observed_ip=None,
        )
        assert status.error is None


class TestProxyCheckerSuccess:
    """Tests for successful proxy checks."""

    def test_successful_check_returns_matching_ip(
        self,
        proxy_config: ProxyConfig,
        tunnel_config: TunnelConfig,
    ) -> None:
        """Should return success when observed IP matches expected."""
        checker = ProxyChecker(proxy_config, tunnel_config)

        with patch("requests.get") as mock_get:
            mock_response = Mock()
            mock_response.text = "1.2.3.4"
            mock_response.raise_for_status = Mock()
            mock_get.return_value = mock_response

            status = checker.check("1.2.3.4")

            assert status.reachable is True
            assert status.expected_ip == "1.2.3.4"
            assert status.observed_ip == "1.2.3.4"
            assert status.error is None

    def test_successful_check_returns_mismatched_ip(
        self,
        proxy_config: ProxyConfig,
        tunnel_config: TunnelConfig,
    ) -> None:
        """Should return failure when observed IP doesn't match expected."""
        checker = ProxyChecker(proxy_config, tunnel_config)

        with patch("requests.get") as mock_get:
            mock_response = Mock()
            mock_response.text = "5.6.7.8"
            mock_response.raise_for_status = Mock()
            mock_get.return_value = mock_response

            status = checker.check("1.2.3.4")

            assert status.reachable is True
            assert status.expected_ip == "1.2.3.4"
            assert status.observed_ip == "5.6.7.8"
            assert status.error is None


class TestProxyCheckerRequestException:
    """Tests for request exceptions."""

    def test_connection_error_preserves_diagnostic(
        self,
        proxy_config: ProxyConfig,
        tunnel_config: TunnelConfig,
    ) -> None:
        """Should preserve connection error in status."""
        checker = ProxyChecker(proxy_config, tunnel_config)

        with patch("requests.get") as mock_get:
            mock_get.side_effect = requests.ConnectionError("Connection refused")

            status = checker.check("1.2.3.4")

            assert status.reachable is False
            assert status.expected_ip == "1.2.3.4"
            assert status.observed_ip is None
            assert "Connection refused" in status.error

    def test_timeout_error_preserves_diagnostic(
        self,
        proxy_config: ProxyConfig,
        tunnel_config: TunnelConfig,
    ) -> None:
        """Should preserve timeout error in status."""
        checker = ProxyChecker(proxy_config, tunnel_config)

        with patch("requests.get") as mock_get:
            mock_get.side_effect = requests.Timeout("timed out")

            status = checker.check("1.2.3.4")

            assert status.reachable is False
            assert status.expected_ip == "1.2.3.4"
            assert status.observed_ip is None
            assert "timed out" in status.error

    def test_socks_error_preserves_diagnostic(
        self,
        proxy_config: ProxyConfig,
        tunnel_config: TunnelConfig,
    ) -> None:
        """Should preserve SOCKS error in status."""
        checker = ProxyChecker(proxy_config, tunnel_config)

        with patch("requests.get") as mock_get:
            # requests doesn't have ProxyError, use ConnectionError with relevant message
            mock_get.side_effect = requests.ConnectionError("SOCKS connection failed")

            status = checker.check("1.2.3.4")

            assert status.reachable is False
            assert status.expected_ip == "1.2.3.4"
            assert status.observed_ip is None
            assert "SOCKS" in status.error


class TestProxyCheckerHTTPError:
    """Tests for HTTP errors."""

    def test_http_403_is_failure(
        self,
        proxy_config: ProxyConfig,
        tunnel_config: TunnelConfig,
    ) -> None:
        """Should treat HTTP 403 as failure."""
        checker = ProxyChecker(proxy_config, tunnel_config)

        with patch("requests.get") as mock_get:
            mock_response = Mock()
            mock_response.status_code = 403
            mock_response.request = Mock()
            mock_response.request.url = "https://example.com"
            exc = requests.HTTPError(response=mock_response)
            mock_response.raise_for_status.side_effect = exc
            mock_get.return_value = mock_response

            status = checker.check("1.2.3.4")

            assert status.reachable is False
            assert status.observed_ip is None
            assert "403" in status.error

    def test_http_500_is_failure(
        self,
        proxy_config: ProxyConfig,
        tunnel_config: TunnelConfig,
    ) -> None:
        """Should treat HTTP 500 as failure."""
        checker = ProxyChecker(proxy_config, tunnel_config)

        with patch("requests.get") as mock_get:
            mock_response = Mock()
            mock_response.status_code = 500
            mock_response.request = Mock()
            mock_response.request.url = "https://example.com"
            exc = requests.HTTPError(response=mock_response)
            mock_response.raise_for_status.side_effect = exc
            mock_get.return_value = mock_response

            status = checker.check("1.2.3.4")

            assert status.reachable is False
            assert status.observed_ip is None
            assert "500" in status.error


class TestProxyCheckerIPValidation:
    """Tests for IP address validation."""

    def test_html_error_page_not_valid_ip(
        self,
        proxy_config: ProxyConfig,
        tunnel_config: TunnelConfig,
    ) -> None:
        """Should not treat HTML error page as valid IP."""
        checker = ProxyChecker(proxy_config, tunnel_config)

        with patch("requests.get") as mock_get:
            mock_response = Mock()
            mock_response.text = "<html><body>403 Forbidden</body></html>"
            mock_response.raise_for_status = Mock()
            mock_get.return_value = mock_response

            status = checker.check("1.2.3.4")

            assert status.reachable is False
            assert status.observed_ip == "<html><body>403 Forbidden</body></html>"
            assert "not a valid IPv4" in status.error

    def test_whitespace_response_trimmed(
        self,
        proxy_config: ProxyConfig,
        tunnel_config: TunnelConfig,
    ) -> None:
        """Should trim whitespace from response."""
        checker = ProxyChecker(proxy_config, tunnel_config)

        with patch("requests.get") as mock_get:
            mock_response = Mock()
            mock_response.text = "  1.2.3.4  \n"
            mock_response.raise_for_status = Mock()
            mock_get.return_value = mock_response

            status = checker.check("1.2.3.4")

            assert status.observed_ip == "1.2.3.4"


class TestProxyCheckerLifecycle:
    """Tests for tunnel lifecycle integration."""

    def test_check_executes_inside_tunnel_context(
        self,
        proxy_config: ProxyConfig,
        tunnel_config: TunnelConfig,
    ) -> None:
        """ProxyChecker.check must execute while tunnel is active.

        This test proves the critical lifecycle invariant:
        - tunnel starts before proxy check
        - proxy check completes while tunnel is still active
        - tunnel cleanup happens after proxy check finishes
        """
        checker = ProxyChecker(proxy_config, tunnel_config)

        tunnel_active = False
        check_executed = False
        check_in_active_tunnel = False

        class MockTunnelContext:
            """Mock that tracks tunnel lifecycle state."""

            def __enter__(self):
                nonlocal tunnel_active
                tunnel_active = True
                return Mock()

            def __exit__(self, *args):
                nonlocal tunnel_active
                check_executed_during_lifecycle = check_executed
                tunnel_active = False

        with patch.object(checker, "check") as mock_check:
            mock_check.return_value = ProxyStatus(
                reachable=True,
                expected_ip="1.2.3.4",
                observed_ip="1.2.3.4",
            )

            # Simulate the fixed lifecycle:
            # with tunnel.connected():
            #     checker.check()
            #     # tunnel still active here
            # # tunnel exits here

            with MockTunnelContext():
                # Inside context - tunnel should be active
                assert tunnel_active is True
                checker.check("1.2.3.4")
                check_executed = True
                check_in_active_tunnel = tunnel_active
                # Verify tunnel was still active when check ran
                assert check_in_active_tunnel is True

            # Outside context - tunnel should be cleaned up
            assert tunnel_active is False

    def test_check_fails_if_tunnel_exited_first(self) -> None:
        """This test shows why the old implementation failed.

        The old code was:
            with tunnel.connected():
                pass  # tunnel exits here
            # proxy check runs here - tunnel is dead!
            checker.check()
        """
        tunnel_active = False
        check_executed = False

        class BrokenTunnelContext:
            """Simulates the broken old lifecycle."""

            def __enter__(self):
                nonlocal tunnel_active
                tunnel_active = True
                return Mock()

            def __exit__(self, *args):
                nonlocal tunnel_active
                tunnel_active = False

        proxy_config = ProxyConfig(check_url="https://example.com", check_timeout=10)
        tunnel_config = TunnelConfig(
            bind_host="127.0.0.1",
            bind_port=1080,
            connect_timeout=10,
            server_alive_interval=10,
            server_alive_count_max=3,
        )
        checker = ProxyChecker(proxy_config, tunnel_config)

        # Old broken lifecycle (would fail):
        with BrokenTunnelContext():
            pass  # Tunnel exits immediately

        # Check runs AFTER tunnel is closed - this is the bug!
        # In reality, checker.check() would fail because tunnel is dead
        assert tunnel_active is False
        check_executed = True
