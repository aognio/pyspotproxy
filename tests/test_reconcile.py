"""Tests for the Reconciler module."""

from types import SimpleNamespace
from unittest.mock import MagicMock, patch
import pytest

from pyspotproxy.config import Config, SSHConfig, TunnelConfig, RedsocksConfig, ProxyConfig
from pyspotproxy.reconcile import (
    ReconciliationError,
    ProxyPathError,
    Reconciler,
)
from pyspotproxy.runtime import (
    ComponentState,
    OperationalState,
    SystemState,
    VmState,
    TunnelComponentState,
    RedsocksComponentState,
    RoutingComponentState,
)


@pytest.fixture
def mock_config() -> Config:
    """Create a mock config for testing."""
    ssh = SimpleNamespace()
    ssh.private_key = MagicMock()
    ssh.private_key.read_text.return_value = "ssh-rsa AAAAB..."
    ssh.public_key = MagicMock()
    ssh.public_key.read_text.return_value = "ssh-rsa AAAAB3NzaC1..."
    ssh.username = "testuser"
    ssh.port = 22

    tunnel = SimpleNamespace()
    tunnel.bind_host = "127.0.0.1"
    tunnel.bind_port = 1080

    routing_redsocks = SimpleNamespace()
    routing_redsocks.bind_host = "127.0.0.1"
    routing_redsocks.bind_port = 12345

    proxy = SimpleNamespace()
    proxy.check_url = "https://ifconfig.me/ip"
    proxy.check_timeout = 10

    config = SimpleNamespace()
    config.cloud = SimpleNamespace()
    config.cloud.gcp = SimpleNamespace()
    config.cloud.gcp.instance = SimpleNamespace()
    config.routing = SimpleNamespace()
    config.ssh = ssh
    config.tunnel = tunnel
    config.routing.redsocks = routing_redsocks
    config.routing.users = ("testuser",)
    config.routing.ports = (80, 443)
    config.proxy = proxy
    config.monitoring = SimpleNamespace(interval=5)
    config.cloud.gcp.instance.name = "test-instance"
    config.cloud.gcp.project = "test-project"
    config.cloud.gcp.zone = "us-central1-a"
    return config


@pytest.fixture
def mock_runtime_paths():
    """Mock runtime paths for supervisor PID."""
    paths = MagicMock()
    paths.supervisor_pid = MagicMock()
    paths.supervisor_pid.exists.return_value = False
    paths.base_dir = MagicMock()
    paths.base_dir.exists.return_value = True
    return paths


class TestReconcilerInspect:
    """Tests for Reconciler.inspect()."""

    def test_inspect_returns_system_state(
        self, mock_config: Config, mock_runtime_paths
    ) -> None:
        """inspect() should return a complete SystemState."""
        with patch("pyspotproxy.reconcile.GCPCompute") as MockGCP:
            mock_compute = MagicMock()
            MockGCP.return_value = mock_compute
            mock_compute.get_instance.return_value = None

            with patch("pyspotproxy.reconcile.ManagedTunnel") as MockTunnel:
                mock_tunnel = MagicMock()
                MockTunnel.return_value = mock_tunnel
                mock_tunnel.status.return_value = MagicMock(
                    running=False, owned_by_spotproxy=False,
                    pid=None, target_ip=None,
                )

                with patch("pyspotproxy.reconcile.RedsocksManager") as MockRedsocks:
                    mock_redsocks = MagicMock()
                    MockRedsocks.return_value = mock_redsocks
                    mock_redsocks.is_listening.return_value = False

                    with patch("pyspotproxy.reconcile.NftablesRouter") as MockRouter:
                        mock_router = MagicMock()
                        MockRouter.return_value = mock_router
                        mock_router.is_active.return_value = False
                        mock_router.get_runtime_uids.return_value = []

                        with patch("pyspotproxy.runtime.get_runtime_paths", return_value=mock_runtime_paths):
                            reconciler = Reconciler(mock_config)
                            state = reconciler.inspect()

                            assert state is not None
                            assert state.operational == OperationalState.STOPPED
                            assert state.vm.state == ComponentState.MISSING
                            assert state.tunnel.state == ComponentState.MISSING
                            assert state.redsocks.state == ComponentState.MISSING
                            assert state.routing.state == ComponentState.MISSING

    def test_inspect_healthy_when_all_running(
        self, mock_config: Config, mock_runtime_paths
    ) -> None:
        """inspect() should return HEALTHY when all components are healthy."""
        with patch("pyspotproxy.reconcile.GCPCompute") as MockCompute:
            mock_compute = MagicMock()
            MockCompute.return_value = mock_compute
            mock_instance = MagicMock()
            mock_compute.get_instance.return_value = mock_instance
            mock_health = MagicMock()
            mock_health.exists = True
            mock_health.running = True
            mock_health.public_ip = "1.2.3.4"
            mock_compute.health.return_value = mock_health

            with patch("pyspotproxy.reconcile.ManagedTunnel") as MockTunnel:
                mock_tunnel = MagicMock()
                MockTunnel.return_value = mock_tunnel
                mock_tunnel.status.return_value = MagicMock(
                    running=True, owned_by_spotproxy=True,
                    pid=12345, target_ip="1.2.3.4",
                )

                with patch("pyspotproxy.reconcile.RedsocksManager") as MockRedsocks:
                    mock_redsocks = MagicMock()
                    MockRedsocks.return_value = mock_redsocks
                    mock_redsocks.is_listening.return_value = True

                    with patch("pyspotproxy.reconcile.NftablesRouter") as MockRouter:
                        mock_router = MagicMock()
                        MockRouter.return_value = mock_router
                        mock_router.is_active.return_value = True
                        mock_router.get_runtime_uids.return_value = [1000]
                        mock_router._get_uid.return_value = 1000

                        mock_runtime_paths.supervisor_pid.exists.return_value = True
                        mock_runtime_paths.supervisor_pid.read_text.return_value = "12345"
                        with patch("pyspotproxy.runtime.get_runtime_paths", return_value=mock_runtime_paths):
                            with patch("os.kill"):
                                reconciler = Reconciler(mock_config)
                                state = reconciler.inspect()

                            assert state.operational == OperationalState.HEALTHY
                            assert state.vm.state == ComponentState.HEALTHY
                            assert state.tunnel.state == ComponentState.HEALTHY
                            assert state.redsocks.state == ComponentState.HEALTHY
                            assert state.routing.state == ComponentState.HEALTHY


class TestReconcilerReconcileVm:
    """Tests for Reconciler.reconcile_vm()."""

    def test_provisions_missing_vm(self, mock_config: Config) -> None:
        """reconcile_vm() should provision missing VM."""
        with patch("pyspotproxy.reconcile.GCPCompute") as MockCompute:
            mock_compute = MagicMock()
            MockCompute.return_value = mock_compute
            mock_compute.get_instance.return_value = None
            mock_instance = MagicMock()
            mock_compute.create_instance.return_value = mock_instance
            mock_health = MagicMock()
            mock_health.exists = True
            mock_health.running = True
            mock_health.public_ip = "1.2.3.4"
            mock_compute.health.return_value = mock_health

            with patch("pyspotproxy.reconcile.SSHProvisioner") as MockSSH:
                mock_ssh = MagicMock()
                MockSSH.return_value = mock_ssh
                mock_ssh.test.return_value = MagicMock(reachable=True)

                reconciler = Reconciler(mock_config)
                result = reconciler.reconcile_vm()

                assert result.success is True
                assert "1.2.3.4" in result.message
                mock_compute.create_instance.assert_called_once()

    def test_reuses_existing_running_vm(self, mock_config: Config) -> None:
        """reconcile_vm() should reuse existing running VM."""
        with patch("pyspotproxy.reconcile.GCPCompute") as MockCompute:
            mock_compute = MagicMock()
            MockCompute.return_value = mock_compute
            mock_instance = MagicMock()
            mock_compute.get_instance.return_value = mock_instance
            mock_health = MagicMock()
            mock_health.exists = True
            mock_health.running = True
            mock_health.public_ip = "5.6.7.8"
            mock_compute.health.return_value = mock_health

            with patch("pyspotproxy.reconcile.SSHProvisioner") as MockSSH:
                mock_ssh = MagicMock()
                MockSSH.return_value = mock_ssh
                mock_ssh.test.return_value = MagicMock(reachable=True)

                reconciler = Reconciler(mock_config)
                result = reconciler.reconcile_vm()

                assert result.success is True
                mock_compute.create_instance.assert_not_called()

    def test_replacement_removes_stale_known_hosts_entry(
        self, mock_config: Config
    ) -> None:
        instance = SimpleNamespace(instance_id="new-instance")
        health = SimpleNamespace(exists=True, running=True, public_ip="1.2.3.4")
        with patch("pyspotproxy.reconcile.GCPCompute") as MockCompute:
            compute = MockCompute.return_value
            compute.get_instance.return_value = instance
            compute.health.return_value = health
            with patch("pyspotproxy.reconcile.SSHProvisioner") as MockSSH:
                ssh = MockSSH.return_value
                ssh.test.return_value = SimpleNamespace(reachable=True)
                with patch(
                    "pyspotproxy.reconcile.load_vm_identity",
                    return_value={"instance_id": "old-instance"},
                ), patch("pyspotproxy.reconcile.save_vm_identity"):
                    Reconciler(mock_config).reconcile_vm()

        ssh.prepare_for_vm.assert_called_once_with(
            "1.2.3.4", replacement=True,
            previous_identity="old-instance", current_identity="new-instance",
        )

    def test_unchanged_identity_preserves_known_hosts(
        self, mock_config: Config
    ) -> None:
        instance = SimpleNamespace(instance_id="same-instance")
        health = SimpleNamespace(exists=True, running=True, public_ip="1.2.3.4")
        with patch("pyspotproxy.reconcile.GCPCompute") as MockCompute:
            compute = MockCompute.return_value
            compute.get_instance.return_value = instance
            compute.health.return_value = health
            with patch("pyspotproxy.reconcile.SSHProvisioner") as MockSSH:
                ssh = MockSSH.return_value
                ssh.test.return_value = SimpleNamespace(reachable=True)
                with patch(
                    "pyspotproxy.reconcile.load_vm_identity",
                    return_value={"instance_id": "same-instance"},
                ), patch("pyspotproxy.reconcile.save_vm_identity"):
                    Reconciler(mock_config).reconcile_vm()

        ssh.prepare_for_vm.assert_called_once_with(
            "1.2.3.4", replacement=False,
            previous_identity="same-instance", current_identity="same-instance",
        )


class TestReconcilerReconcileTunnel:
    """Tests for Reconciler.reconcile_tunnel()."""

    def test_tunnel_stale_after_vm_ip_change(self, mock_config: Config) -> None:
        """reconcile_tunnel() should detect stale tunnel after IP change."""
        with patch("pyspotproxy.reconcile.GCPCompute") as MockCompute:
            mock_compute = MagicMock()
            MockCompute.return_value = mock_compute
            mock_instance = MagicMock()
            mock_compute.get_instance.return_value = mock_instance
            mock_health = MagicMock()
            mock_health.exists = True
            mock_health.running = True
            mock_health.public_ip = "5.6.7.8"
            mock_compute.health.return_value = mock_health

            with patch("pyspotproxy.reconcile.ManagedTunnel") as MockTunnel:
                mock_tunnel = MagicMock()
                MockTunnel.return_value = mock_tunnel
                mock_tunnel.status.return_value = MagicMock(
                    running=True, owned_by_spotproxy=True,
                    pid=12345, target_ip="1.2.3.4",
                )
                mock_tunnel.start.return_value = None

                reconciler = Reconciler(mock_config)
                result = reconciler.reconcile_tunnel()

                assert result.success is True
                assert "5.6.7.8" in result.message

                mock_tunnel.stop.assert_called_once()
                mock_tunnel.start.assert_called_once()

    def test_tunnel_foreign_process_blocks_start(self, mock_config: Config) -> None:
        """reconcile_tunnel() should raise error when port is occupied."""
        with patch("pyspotproxy.reconcile.GCPCompute") as MockCompute:
            mock_compute = MagicMock()
            MockCompute.return_value = mock_compute
            mock_instance = MagicMock()
            mock_compute.get_instance.return_value = mock_instance
            mock_health = MagicMock()
            mock_health.exists = True
            mock_health.running = True
            mock_health.public_ip = "1.2.3.4"
            mock_compute.health.return_value = mock_health

            with patch("pyspotproxy.reconcile.ManagedTunnel") as MockTunnel:
                mock_tunnel = MagicMock()
                MockTunnel.return_value = mock_tunnel
                mock_tunnel.status.return_value = MagicMock(
                    running=True, owned_by_spotproxy=False,
                    pid=99999, target_ip=None,
                )

                reconciler = Reconciler(mock_config)
                with pytest.raises(ReconciliationError, match="foreign process"):
                    reconciler.reconcile_tunnel()


class TestReconcilerReconcileRouting:
    """Tests for Reconciler.reconcile_routing()."""

    def test_disable_routing_removes_rules(self, mock_config: Config) -> None:
        """reconcile_routing(enable_routing=False) should disable routing."""
        with patch("pyspotproxy.reconcile.NftablesRouter") as MockRouter:
            mock_router = MagicMock()
            MockRouter.return_value = mock_router
            mock_router.is_active.return_value = True

            reconciler = Reconciler(mock_config)
            result = reconciler.reconcile_routing(enable_routing=False)

            assert result.success is True
            mock_router.disable.assert_called_once()

    def test_enable_routing_configures_nftables(self, mock_config: Config) -> None:
        """reconcile_routing(enable_routing=True) should enable routing."""
        with patch("pyspotproxy.reconcile.NftablesRouter") as MockRouter:
            mock_router = MagicMock()
            MockRouter.return_value = mock_router
            mock_router.is_active.return_value = False
            mock_router._get_uid.return_value = 1000

            reconciler = Reconciler(mock_config)
            result = reconciler.reconcile_routing(enable_routing=True)

            assert result.success is True
            mock_router.enable.assert_called_once()
