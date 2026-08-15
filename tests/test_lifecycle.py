"""Tests for singleton lifecycle and signal semantics."""

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from pyspotproxy.config import Config
from pyspotproxy.main import parse_args, service_start, service_stop
from pyspotproxy.reconcile import ReconciliationError, Reconciler
from pyspotproxy.supervisor import run_supervisor


def make_config() -> Config:
    config = MagicMock()
    config.monitoring.interval = 5
    config.routing.redsocks = SimpleNamespace(bind_host="127.0.0.1", bind_port=12345)
    config.tunnel = SimpleNamespace(bind_host="127.0.0.1", bind_port=1080)
    config.ssh = SimpleNamespace(
        private_key="/tmp/private",
        public_key="/tmp/public",
        username="testuser",
        port=22,
    )
    config.cloud.gcp.instance.name = "spotproxy-vm"
    return config


def test_status_is_registered_as_a_top_level_command(monkeypatch) -> None:
    monkeypatch.setattr("sys.argv", ["pyspotproxy", "status"])
    args = parse_args()
    assert args.command == "status"


def test_verbose_global_option_and_short_alias(monkeypatch) -> None:
    monkeypatch.setattr("sys.argv", ["pyspotproxy", "--verbose", "status"])
    assert parse_args().verbose is True
    monkeypatch.setattr("sys.argv", ["pyspotproxy", "-v", "status"])
    assert parse_args().verbose is True


def test_doctor_diagnose_creates_compute_adapter() -> None:
    config = make_config()
    console = MagicMock()
    report = MagicMock(healthy=True)

    with patch("pyspotproxy.main.GCPCompute") as compute_type:
        with patch("pyspotproxy.main.Doctor") as doctor_type:
            doctor_type.return_value.diagnose.return_value = report
            with patch("pyspotproxy.main._render_report"):
                from pyspotproxy.main import doctor_diagnose

                doctor_diagnose(config, console)

    compute_type.assert_called_once_with(config.cloud.gcp)

def test_foreground_start_uses_run_supervisor_without_forking() -> None:
    config = make_config()
    console = MagicMock()

    with patch("pyspotproxy.main.is_supervisor_running", return_value=False):
        with patch("pyspotproxy.main.ensure_single_supervisor", return_value=True):
            with patch("pyspotproxy.main.run_supervisor", return_value=0) as run:
                with pytest.raises(SystemExit) as raised:
                    service_start(config, console, foreground=True)

    assert raised.value.code == 0
    run.assert_called_once_with(config)


def test_start_is_idempotent_when_supervisor_is_running() -> None:
    config = make_config()
    console = MagicMock()

    with patch("pyspotproxy.main.is_supervisor_running", return_value=True):
        with patch("pyspotproxy.main.service_status") as status:
            service_start(config, console)

    status.assert_called_once_with(config, console)


def test_stop_tears_down_only_managed_components() -> None:
    config = make_config()
    console = MagicMock()
    paths = MagicMock()
    paths.supervisor_pid.read_text.return_value = "321"
    paths.supervisor_pid.exists.return_value = True

    with patch("pyspotproxy.runtime.get_runtime_paths", return_value=paths):
        with patch("pyspotproxy.main.is_supervisor_running", side_effect=[True, False]):
            with patch("pyspotproxy.main.os.kill") as kill:
                with patch("pyspotproxy.main.NftablesRouter") as router_type:
                    with patch("pyspotproxy.main.ManagedTunnel") as tunnel_type:
                        with patch("pyspotproxy.main.GCPCompute") as compute_type:
                            service_stop(config, console)

    kill.assert_called_once()
    router_type.return_value.disable.assert_called_once_with()
    tunnel_type.return_value.stop.assert_called_once_with()
    compute_type.return_value.delete_instance_by_name.assert_called_once_with(
        "spotproxy-vm"
    )
    paths.supervisor_pid.unlink.assert_called_once_with(missing_ok=True)
    paths.supervisor_lock.unlink.assert_called_once_with(missing_ok=True)


def test_sigterm_handler_only_stops_supervision() -> None:
    config = make_config()
    supervisor = MagicMock()

    with patch("pyspotproxy.supervisor.Supervisor", return_value=supervisor):
        with patch("pyspotproxy.supervisor.signal.signal") as register:
            with patch("pyspotproxy.supervisor.release_supervisor_lock"):
                run_supervisor(config)

    handlers = {call.args[0]: call.args[1] for call in register.call_args_list}
    handlers[__import__("signal").SIGTERM](__import__("signal").SIGTERM, None)
    supervisor.stop.assert_called_once_with()
    supervisor.run.assert_called_once_with(startup_fd=None)


def test_redsocks_failure_disables_routing() -> None:
    reconciler = Reconciler.__new__(Reconciler)
    reconciler.reconcile_vm = MagicMock()
    reconciler.reconcile_tunnel = MagicMock()
    reconciler.reconcile_proxy = MagicMock()
    reconciler.reconcile_redsocks = MagicMock(
        side_effect=ReconciliationError("redsocks unavailable")
    )
    reconciler.reconcile_routing = MagicMock()

    with pytest.raises(ReconciliationError):
        reconciler.reconcile_full()

    reconciler.reconcile_routing.assert_called_once_with(enable_routing=False)


def test_foreign_redsocks_listener_blocks_convergence_and_routing() -> None:
    reconciler = Reconciler.__new__(Reconciler)
    reconciler.reconcile_vm = MagicMock()
    reconciler._redsocks = MagicMock()
    reconciler._redsocks.is_healthy.return_value = False
    reconciler._redsocks.inspect_configuration.return_value = MagicMock(
        matches=True,
        path="/etc/redsocks.conf",
        mismatches={},
    )
    reconciler._redsocks.ensure_service.side_effect = None

    with pytest.raises(ReconciliationError, match="not listening"):
        reconciler.reconcile_redsocks()
    reconciler._redsocks.ensure_service.assert_called_once_with()
