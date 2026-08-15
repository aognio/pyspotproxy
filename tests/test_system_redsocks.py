"""Tests for the single system-managed redsocks architecture."""

from pathlib import Path
from unittest.mock import MagicMock, patch

from pyspotproxy.config import RedsocksConfig, TunnelConfig
from pyspotproxy.routing.redsocks import RedsocksManager


def make_manager(tmp_path: Path) -> RedsocksManager:
    return RedsocksManager(
        RedsocksConfig("127.0.0.1", 12345),
        TunnelConfig("127.0.0.1", 1080),
        config_path=tmp_path / "redsocks.conf",
    )


def test_configuration_parser_ignores_comments_and_field_order(tmp_path: Path) -> None:
    manager = make_manager(tmp_path)
    values = manager.parse_configuration(
        """
        base { log_info = on; }
        redsocks {
            // fields may be reordered
            type = socks5;
            port = 1080;
            local_port = 12345;
            /* comments may contain port = 9999; */
            ip = 127.0.0.1;
            local_ip = 127.0.0.1;
        }
        """
    )
    assert values == {
        "type": "socks5",
        "port": "1080",
        "local_port": "12345",
        "ip": "127.0.0.1",
        "local_ip": "127.0.0.1",
    }


def test_configuration_reports_endpoint_mismatches(tmp_path: Path) -> None:
    manager = make_manager(tmp_path)
    path = tmp_path / "redsocks.conf"
    path.write_text(
        "redsocks {\n"
        " local_ip = 127.0.0.1;\n local_port = 12346;\n"
        " ip = 127.0.0.2;\n port = 1081;\n type = socks4;\n}"
    )
    status = manager.inspect_configuration()
    assert not status.matches
    assert status.mismatches["local_port"] == ("12345", "12346")
    assert status.mismatches["ip"] == ("127.0.0.1", "127.0.0.2")
    assert status.mismatches["port"] == ("1080", "1081")
    assert status.mismatches["type"] == ("socks5", "socks4")


def test_start_uses_systemctl_and_never_popen(tmp_path: Path) -> None:
    manager = make_manager(tmp_path)
    with patch.object(manager, "service_status", side_effect=[
        MagicMock(installed=True, active=False, enabled=False),
        MagicMock(installed=True, active=True, enabled=True),
    ]):
        with patch.object(manager, "_systemctl_privileged") as systemctl:
            systemctl.return_value.returncode = 0
            manager.start()

    assert [call.args[0] for call in systemctl.call_args_list] == [
        ["enable", "redsocks"],
        ["start", "redsocks"],
    ]


def test_stop_does_not_stop_system_service(tmp_path: Path) -> None:
    manager = make_manager(tmp_path)
    with patch.object(manager, "_systemctl_privileged") as systemctl:
        manager.stop()
    systemctl.assert_not_called()


def test_configuration_repair_updates_only_existing_redsocks_fields(tmp_path: Path) -> None:
    manager = make_manager(tmp_path)
    original = """base { log_info = on; }
redsocks {
    local_ip = 127.0.0.1;
    local_port = 12346;
    ip = 127.0.0.2;
    port = 1081;
    type = socks4;
}
redudp { local_port = 10053; }
"""
    repaired = manager.repair_configuration_text(original)
    assert repaired is not None
    assert "local_port = 12345;" in repaired
    assert "ip = 127.0.0.1;" in repaired
    assert "port = 1080;" in repaired
    assert "type = socks5;" in repaired
    assert "redudp { local_port = 10053; }" in repaired
