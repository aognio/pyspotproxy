"""Tests for the nftables router module."""

import subprocess
from unittest.mock import MagicMock, patch, Mock

import pytest

from pyspotproxy.routing.nftables import NftablesError, NftablesRouter, SubprocessTimeout


class TestNftablesRouterGenerateRuleset:
    """Tests for ruleset generation."""

    def test_empty_uids_no_elements(self) -> None:
        """Empty UID list should not produce empty elements={}."""
        router = NftablesRouter()
        script = router._generate_ruleset(uids=[], ports=[80, 443], redsocks_port=12345)

        assert "elements = {  }" not in script
        assert "type uid" in script
        assert "80" in script
        assert "443" in script

    def test_single_uid_creates_elements(self) -> None:
        """Single UID should generate valid elements declaration."""
        router = NftablesRouter()
        script = router._generate_ruleset(uids=[1005], ports=[80, 443], redsocks_port=12345)

        assert "elements = { 1005 }" in script
        assert "type uid" in script

    def test_multiple_uids_creates_elements(self) -> None:
        """Multiple UIDs should generate valid elements with all UIDs."""
        router = NftablesRouter()
        script = router._generate_ruleset(uids=[1005, 1006, 1010], ports=[80, 443], redsocks_port=12345)

        assert "elements = { 1005, 1006, 1010 }" in script
        assert "type uid" in script

    def test_correct_port_type(self) -> None:
        """TCP ports should be in 'tcp dport' clause, not UID type."""
        router = NftablesRouter()
        script = router._generate_ruleset(uids=[1005], ports=[80, 443], redsocks_port=12345)

        assert "tcp dport" in script
        assert "type uid" in script
        assert "80" in script
        assert "443" in script

    def test_loopback_excluded(self) -> None:
        """127.0.0.0/8 should be excluded from routing."""
        router = NftablesRouter()
        script = router._generate_ruleset(uids=[1005], ports=[80, 443], redsocks_port=12345)

        assert "ip daddr != 127.0.0.0/8" in script

    def test_redirect_uses_configured_port(self) -> None:
        """Redirect should use the configured redsocks port."""
        router = NftablesRouter()
        script = router._generate_ruleset(uids=[1005], ports=[80, 443], redsocks_port=12345)

        assert "redirect to :12345" in script

    def test_redirect_uses_custom_port(self) -> None:
        """Redirect should use custom port when specified."""
        router = NftablesRouter()
        script = router._generate_ruleset(uids=[1005], ports=[80], redsocks_port=54321)

        assert "redirect to :54321" in script
        assert "tcp dport { 80 }" in script

    def test_table_and_chain_structure(self) -> None:
        """Ruleset should have correct table/chain structure."""
        router = NftablesRouter()
        script = router._generate_ruleset(uids=[1005], ports=[80, 443], redsocks_port=12345)

        assert f"table ip {router.TABLE_NAME}" in script
        assert f"set {router.SET_NAME}" in script
        assert f"chain {router.CHAIN_NAME}" in script

    def test_nat_hook_in_chain(self) -> None:
        """Chain should have correct NAT output hook."""
        router = NftablesRouter()
        script = router._generate_ruleset(uids=[1005], ports=[80, 443], redsocks_port=12345)

        assert "type nat hook output priority dstnat" in script
        assert "policy accept" in script

    def test_skuid_match_in_rule(self) -> None:
        """Rule should match skuid against routed_users set."""
        router = NftablesRouter()
        script = router._generate_ruleset(uids=[1005], ports=[80, 443], redsocks_port=12345)

        assert f"meta skuid @{router.SET_NAME}" in script

    def test_fail_closed_rules_block_quic_and_ipv6(self) -> None:
        router = NftablesRouter()
        script = router._generate_ruleset([1005], [80, 443], 12345)

        assert "udp dport 443 reject" in script
        assert "table ip6 pyspotproxy_leak" in script
        assert "ip6 daddr != ::1 reject" in script

    def test_unavailable_proxy_rejects_web_tcp(self) -> None:
        router = NftablesRouter()
        script = router._generate_ruleset([1005], [80, 443], 12345, proxy_available=False)

        assert "tcp dport { 80, 443 } reject with tcp reset" in script
        assert "redirect to :12345" not in script


class TestNftablesRouterEnable:
    """Tests for enabling routing."""

    def test_validates_before_apply(self) -> None:
        """Should validate ruleset before applying."""
        router = NftablesRouter()

        with patch("subprocess.run") as mock_run:
            mock_run.return_value = Mock(returncode=0, stderr="")

            router.enable(uids=[1005], ports=[80, 443])

            calls = mock_run.call_args_list
            assert len(calls) == 2
            validate_call = calls[0]
            apply_call = calls[1]

            assert "-c" in validate_call[0][0]
            assert "-c" not in apply_call[0][0]

    def test_apply_only_if_valid(self) -> None:
        """Should not apply if validation fails."""
        router = NftablesRouter()

        with patch("subprocess.run") as mock_run:
            mock_run.return_value = Mock(
                returncode=1,
                stderr="Error: syntax error"
            )

            with pytest.raises(NftablesError, match="validation failed"):
                router.enable(uids=[1005], ports=[80, 443])

            assert mock_run.call_count == 1

    def test_validation_error_message_includes_stderr(self) -> None:
        """Validation error should include nft stderr."""
        router = NftablesRouter()

        with patch("subprocess.run") as mock_run:
            mock_run.return_value = Mock(
                returncode=1,
                stderr="/dev/stdin:5: Error: syntax error"
            )

            with pytest.raises(NftablesError) as exc_info:
                router.enable(uids=[1005], ports=[80, 443])

            assert "syntax error" in str(exc_info.value)

    def test_apply_success(self) -> None:
        """Should apply ruleset after successful validation."""
        router = NftablesRouter()

        with patch("subprocess.run") as mock_run:
            mock_run.return_value = Mock(returncode=0, stderr="")

            router.enable(uids=[1005], ports=[80, 443])

            assert mock_run.call_count == 2

    def test_apply_error_message(self) -> None:
        """Apply error should include stderr."""
        router = NftablesRouter()

        with patch("subprocess.run") as mock_run:
            def side_effect(*args, **kwargs):
                cmd = args[0]
                if "-c" in cmd:
                    return Mock(returncode=0, stderr="")
                return Mock(returncode=1, stderr="Error: could not process")

            mock_run.side_effect = side_effect

            with pytest.raises(NftablesError) as exc_info:
                router.enable(uids=[1005], ports=[80, 443])

            assert "could not process" in str(exc_info.value)

    def test_timeout_raises_subprocess_timeout(self) -> None:
        """Subprocess timeout should raise SubprocessTimeout."""
        router = NftablesRouter()

        with patch("subprocess.run") as mock_run:
            mock_run.side_effect = subprocess.TimeoutExpired("cmd", 10)

            with pytest.raises(SubprocessTimeout) as exc_info:
                router.enable(uids=[1005], ports=[80, 443])

            assert "timed out" in str(exc_info.value)

    def test_uses_sudo_n(self) -> None:
        """Should use sudo -n for non-interactive sudo."""
        router = NftablesRouter()

        with patch("subprocess.run") as mock_run:
            mock_run.return_value = Mock(returncode=0, stderr="")

            router.enable(uids=[1005], ports=[80, 443])

            call_args = mock_run.call_args_list[0][0][0]
            assert "sudo" in call_args
            assert "-n" in call_args

    def test_passes_script_via_stdin(self) -> None:
        """Should pass ruleset script via stdin."""
        router = NftablesRouter()

        with patch("subprocess.run") as mock_run:
            mock_run.return_value = Mock(returncode=0, stderr="")

            router.enable(uids=[1005], ports=[80, 443])

            validate_call = mock_run.call_args_list[0]
            apply_call = mock_run.call_args_list[1]

            assert validate_call[1].get("input") is not None
            assert "table ip pyspotproxy" in validate_call[1]["input"]
            assert apply_call[1].get("input") is not None


class TestNftablesRouterAddUser:
    """Tests for adding users."""

    def test_add_user_returns_uid(self) -> None:
        """Should return UID of added user."""
        router = NftablesRouter()

        with patch.object(router, "is_active", return_value=True):
            with patch.object(router, "_get_uid", return_value=1005):
                with patch.object(router, "_run"):
                    uid = router.add_user("testuser", ephemeral=False)
                    assert uid == 1005

    def test_add_user_calls_nft_when_active(self) -> None:
        """Should call nft add element when routing is active."""
        router = NftablesRouter()

        with patch.object(router, "is_active", return_value=True):
            with patch.object(router, "_get_uid", return_value=1005):
                with patch.object(router, "_run") as mock_run:
                    mock_run.return_value = Mock(returncode=0)
                    router.add_user("testuser", ephemeral=False)
                    mock_run.assert_called_once()

    def test_add_user_skips_nft_when_inactive_persistent(self) -> None:
        """Should skip nft for persistent user when routing inactive."""
        router = NftablesRouter()

        with patch.object(router, "is_active", return_value=False):
            with patch.object(router, "_get_uid", return_value=1005):
                with patch.object(router, "_run") as mock_run:
                    uid = router.add_user("testuser", ephemeral=False)
                    mock_run.assert_not_called()
                    assert uid == 1005

    def test_add_user_fails_ephemeral_when_inactive(self) -> None:
        """Should fail for ephemeral user when routing inactive."""
        router = NftablesRouter()

        with patch.object(router, "is_active", return_value=False):
            with patch.object(router, "_get_uid", return_value=1005):
                with pytest.raises(NftablesError, match="not active"):
                    router.add_user("testuser", ephemeral=True)


class TestNftablesRouterTableExists:
    """Tests for table_exists method."""

    def test_returns_true_when_table_exists(self) -> None:
        """Should return True when nft list table succeeds."""
        router = NftablesRouter()

        with patch.object(router, "_run") as mock_run:
            mock_run.return_value = Mock(returncode=0, stdout="table ip pyspotproxy {")
            assert router.table_exists() is True

    def test_returns_false_when_table_not_found(self) -> None:
        """Should return False when nft list table returns error."""
        router = NftablesRouter()

        with patch.object(router, "_run") as mock_run:
            mock_run.return_value = Mock(returncode=1, stderr="Error: No such file or directory")
            assert router.table_exists() is False

    def test_returns_false_on_timeout(self) -> None:
        """Should return False when nft times out."""
        router = NftablesRouter()

        with patch.object(router, "_run") as mock_run:
            mock_run.side_effect = subprocess.TimeoutExpired("cmd", 10)
            assert router.table_exists() is False


class TestNftablesRouterSetExists:
    """Tests for set_exists method."""

    def test_returns_true_when_set_exists(self) -> None:
        """Should return True when nft list set succeeds."""
        router = NftablesRouter()

        with patch.object(router, "table_exists", return_value=True):
            with patch.object(router, "_run") as mock_run:
                mock_run.return_value = Mock(returncode=0, stdout="set routed_users {")
                assert router.set_exists() is True

    def test_returns_false_when_table_not_exists(self) -> None:
        """Should return False when table doesn't exist."""
        router = NftablesRouter()

        with patch.object(router, "table_exists", return_value=False):
            assert router.set_exists() is False

    def test_returns_false_when_set_not_found(self) -> None:
        """Should return False when nft list set returns error."""
        router = NftablesRouter()

        with patch.object(router, "table_exists", return_value=True):
            with patch.object(router, "_run") as mock_run:
                mock_run.return_value = Mock(returncode=1, stderr="Error: No such file or directory")
                assert router.set_exists() is False


class TestNftablesRouterIsActive:
    """Tests for routing active check."""

    def test_active_when_table_and_set_exist(self) -> None:
        """Should be active when table and set exist."""
        router = NftablesRouter()

        with patch.object(router, "table_exists", return_value=True):
            with patch.object(router, "set_exists", return_value=True):
                assert router.is_active() is True

    def test_inactive_when_no_table(self) -> None:
        """Should be inactive when table doesn't exist."""
        router = NftablesRouter()

        with patch.object(router, "table_exists", return_value=False):
            assert router.is_active() is False

    def test_inactive_when_no_set(self) -> None:
        """Should be inactive when set doesn't exist."""
        router = NftablesRouter()

        with patch.object(router, "table_exists", return_value=True):
            with patch.object(router, "set_exists", return_value=False):
                assert router.is_active() is False


class TestNftablesRouterPolicyInspection:
    def test_reports_missing_protection(self) -> None:
        router = NftablesRouter()
        with patch.object(router, "_list_table", side_effect=[
            "table ip pyspotproxy { meta skuid @routed_users tcp dport { 80, 443 } redirect to :12345 }",
            "",
            "",
        ]):
            policy = router.inspect_policy([80, 443], 12345)

        assert policy.ipv4_web_proxy
        assert not policy.quic_blocked
        assert not policy.ipv6_blocked
        assert not policy.healthy


class TestNftablesRouterGetRuntimeUids:
    """Tests for parsing UIDs from nftables output."""

    def test_parses_uids_from_elements_line(self) -> None:
        """Should parse UIDs when on the same line as elements declaration."""
        router = NftablesRouter()

        with patch.object(router, "set_exists", return_value=True):
            with patch.object(router, "_run") as mock_run:
                mock_run.return_value = Mock(
                    stdout="""table ip pyspotproxy {
    set routed_users {
        type uid
        elements = { 1000, 1005 }
    }
}"""
                )
                uids = router.get_runtime_uids()
                assert 1000 in uids
                assert 1005 in uids

    def test_empty_set(self) -> None:
        """Should return empty list for empty set."""
        router = NftablesRouter()

        with patch.object(router, "set_exists", return_value=True):
            with patch.object(router, "_run") as mock_run:
                mock_run.return_value = Mock(
                    stdout="""table ip pyspotproxy {
    set routed_users {
        type uid
    }
}"""
                )
                uids = router.get_runtime_uids()
                assert uids == []


class TestNftablesRouterDisable:
    """Tests for disabling routing."""

    def test_delete_table(self) -> None:
        """Should delete the routing table."""
        router = NftablesRouter()

        with patch.object(router, "_run") as mock_run:
            mock_run.return_value = Mock(returncode=0)
            router.disable()
            mock_run.assert_called_once()
            args = mock_run.call_args[0][0]
            assert "delete" in args
            assert "table" in args

    def test_ignore_errors(self) -> None:
        """Should ignore CalledProcessError (table may not exist)."""
        router = NftablesRouter()

        with patch.object(router, "_run") as mock_run:
            mock_run.side_effect = subprocess.CalledProcessError(1, "cmd")
            router.disable()
            mock_run.assert_called_once()
