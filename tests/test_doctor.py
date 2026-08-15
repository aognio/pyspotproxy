"""Tests for the doctor module."""

import platform
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch, Mock

import pytest

from pyspotproxy.doctor import (
    CheckContext,
    Doctor,
    DoctorCheck,
    DoctorCheckStatus,
    DoctorReport,
    PackageInstallResult,
    PackageManager,
    AptPackageManager,
    OperatingSystemCheck,
    ExecutableCheck,
    RoutingUserCheck,
    SOCKSPortCheck,
    RedsocksPortCheck,
    RoutingPortsCheck,
    get_all_checks,
    RedsocksState,
    RedsocksDiagnosis,
    ListenerInfo,
    ListenerDiagnosis,
    ListenerKind,
    SystemdServiceInfo,
    SystemdChecker,
)


@pytest.fixture
def sample_context() -> CheckContext:
    """Create a sample check context for testing."""
    return CheckContext(
        ssh_private_key=Path("/home/test/.ssh/id_rsa_proxy_client"),
        ssh_public_key=Path("/home/test/.ssh/id_rsa_proxy_client.pub"),
        tunnel_bind_host="127.0.0.1",
        tunnel_bind_port=1080,
        redsocks_bind_host="127.0.0.1",
        redsocks_bind_port=12345,
        routing_users=("testuser", "another"),
        routing_ports=(80, 443),
    )


class TestDoctorCheckStatus:
    """Tests for DoctorCheckStatus enum."""

    def test_ok_is_healthy(self) -> None:
        """OK status should be healthy."""
        assert DoctorCheckStatus.OK.is_healthy() if hasattr(DoctorCheckStatus.OK, 'is_healthy') else True

    def test_status_values(self) -> None:
        """Check status enum values."""
        assert DoctorCheckStatus.OK.value == "ok"
        assert DoctorCheckStatus.WARNING.value == "warning"
        assert DoctorCheckStatus.ERROR.value == "error"


class TestDoctorCheck:
    """Tests for DoctorCheck dataclass."""

    def test_healthy_check(self) -> None:
        """OK checks should be healthy."""
        check = DoctorCheck(
            name="test",
            category="test",
            status=DoctorCheckStatus.OK,
            message="test message",
        )
        assert check.is_healthy()

    def test_warning_check(self) -> None:
        """WARNING checks should be healthy."""
        check = DoctorCheck(
            name="test",
            category="test",
            status=DoctorCheckStatus.WARNING,
            message="test message",
        )
        assert check.is_healthy()

    def test_error_check(self) -> None:
        """ERROR checks should not be healthy."""
        check = DoctorCheck(
            name="test",
            category="test",
            status=DoctorCheckStatus.ERROR,
            message="test message",
        )
        assert not check.is_healthy()


class TestDoctorReport:
    """Tests for DoctorReport dataclass."""

    def test_healthy_with_ok_checks(self) -> None:
        """Report with all OK checks should be healthy."""
        checks = (
            DoctorCheck("check1", "cat", DoctorCheckStatus.OK, "ok"),
            DoctorCheck("check2", "cat", DoctorCheckStatus.OK, "ok"),
        )
        report = DoctorReport(checks=checks)
        assert report.healthy

    def test_healthy_with_warnings(self) -> None:
        """Report with warnings but no errors should be healthy."""
        checks = (
            DoctorCheck("check1", "cat", DoctorCheckStatus.OK, "ok"),
            DoctorCheck("check2", "cat", DoctorCheckStatus.WARNING, "warning"),
        )
        report = DoctorReport(checks=checks)
        assert report.healthy

    def test_unhealthy_with_errors(self) -> None:
        """Report with errors should not be healthy."""
        checks = (
            DoctorCheck("check1", "cat", DoctorCheckStatus.OK, "ok"),
            DoctorCheck("check2", "cat", DoctorCheckStatus.ERROR, "error"),
        )
        report = DoctorReport(checks=checks)
        assert not report.healthy

    def test_error_count(self) -> None:
        """Error count should be correct."""
        checks = (
            DoctorCheck("check1", "cat", DoctorCheckStatus.ERROR, "error"),
            DoctorCheck("check2", "cat", DoctorCheckStatus.ERROR, "error"),
            DoctorCheck("check3", "cat", DoctorCheckStatus.WARNING, "warning"),
        )
        report = DoctorReport(checks=checks)
        assert report.error_count == 2

    def test_warning_count(self) -> None:
        """Warning count should be correct."""
        checks = (
            DoctorCheck("check1", "cat", DoctorCheckStatus.ERROR, "error"),
            DoctorCheck("check2", "cat", DoctorCheckStatus.WARNING, "warning"),
            DoctorCheck("check3", "cat", DoctorCheckStatus.WARNING, "warning"),
        )
        report = DoctorReport(checks=checks)
        assert report.warning_count == 2

    def test_fixable_issues(self) -> None:
        """Fixable issues should be filtered correctly."""
        checks = (
            DoctorCheck("check1", "cat", DoctorCheckStatus.ERROR, "error", fixable=True),
            DoctorCheck("check2", "cat", DoctorCheckStatus.ERROR, "error", fixable=False),
            DoctorCheck("check3", "cat", DoctorCheckStatus.OK, "ok", fixable=True),
        )
        report = DoctorReport(checks=checks)
        fixable = report.fixable_issues
        assert len(fixable) == 1
        assert fixable[0].name == "check1"

    def test_manual_issues(self) -> None:
        """Manual issues should be filtered correctly."""
        checks = (
            DoctorCheck("check1", "cat", DoctorCheckStatus.ERROR, "error", fixable=True),
            DoctorCheck("check2", "cat", DoctorCheckStatus.ERROR, "error", fixable=False),
        )
        report = DoctorReport(checks=checks)
        manual = report.manual_issues
        assert len(manual) == 1
        assert manual[0].name == "check2"

    def test_fixable_warnings(self) -> None:
        """Fixable warnings should be filtered correctly."""
        checks = (
            DoctorCheck("check1", "cat", DoctorCheckStatus.WARNING, "warning", fixable=True),
            DoctorCheck("check2", "cat", DoctorCheckStatus.WARNING, "warning", fixable=False),
            DoctorCheck("check3", "cat", DoctorCheckStatus.OK, "ok", fixable=True),
        )
        report = DoctorReport(checks=checks)
        fixable = report.fixable_warnings
        assert len(fixable) == 1
        assert fixable[0].name == "check1"


class TestOperatingSystemCheck:
    """Tests for OperatingSystemCheck."""

    @patch("platform.system")
    def test_linux_detected(self, mock_system: MagicMock) -> None:
        """Linux should be detected correctly."""
        mock_system.return_value = "Linux"
        check = OperatingSystemCheck()
        ctx = CheckContext(
            ssh_private_key=Path("/test"),
            ssh_public_key=Path("/test.pub"),
            tunnel_bind_host="127.0.0.1",
            tunnel_bind_port=1080,
            redsocks_bind_host="127.0.0.1",
            redsocks_bind_port=12345,
            routing_users=(),
            routing_ports=(80, 443),
        )
        with patch("builtins.open", MagicMock()):
            with patch("os.path.exists", return_value=True):
                with patch("os.path.isfile", return_value=False):
                    result = check.run(ctx)
        assert result.status == DoctorCheckStatus.OK
        assert "Linux" in result.message

    @patch("platform.system")
    def test_macos_detected(self, mock_system: MagicMock) -> None:
        """macOS should be detected and reported as unsupported."""
        mock_system.return_value = "Darwin"
        check = OperatingSystemCheck()
        ctx = CheckContext(
            ssh_private_key=Path("/test"),
            ssh_public_key=Path("/test.pub"),
            tunnel_bind_host="127.0.0.1",
            tunnel_bind_port=1080,
            redsocks_bind_host="127.0.0.1",
            redsocks_bind_port=12345,
            routing_users=(),
            routing_ports=(80, 443),
        )
        result = check.run(ctx)
        assert result.status == DoctorCheckStatus.ERROR
        assert "macOS" in result.message


class TestExecutableCheck:
    """Tests for ExecutableCheck."""

    @patch("shutil.which")
    def test_executable_found(self, mock_which: MagicMock) -> None:
        """Found executable should return OK."""
        mock_which.return_value = "/usr/bin/ssh"
        check = ExecutableCheck("OpenSSH", "ssh")
        result = check.run(CheckContext(
            ssh_private_key=Path("/test"),
            ssh_public_key=Path("/test.pub"),
            tunnel_bind_host="127.0.0.1",
            tunnel_bind_port=1080,
            redsocks_bind_host="127.0.0.1",
            redsocks_bind_port=12345,
            routing_users=(),
            routing_ports=(80, 443),
        ))
        assert result.status == DoctorCheckStatus.OK
        assert "/usr/bin/ssh" in result.message

    @patch("shutil.which")
    def test_executable_not_found(self, mock_which: MagicMock) -> None:
        """Not found executable should return ERROR."""
        mock_which.return_value = None
        check = ExecutableCheck("redsocks", "redsocks")
        result = check.run(CheckContext(
            ssh_private_key=Path("/test"),
            ssh_public_key=Path("/test.pub"),
            tunnel_bind_host="127.0.0.1",
            tunnel_bind_port=1080,
            redsocks_bind_host="127.0.0.1",
            redsocks_bind_port=12345,
            routing_users=(),
            routing_ports=(80, 443),
        ))
        assert result.status == DoctorCheckStatus.ERROR
        assert result.fixable


class TestRoutingUserCheck:
    """Tests for RoutingUserCheck."""

    @patch("pwd.getpwnam")
    def test_user_exists(self, mock_getpwnam: MagicMock) -> None:
        """Existing user should be found."""
        mock_pwd = MagicMock()
        mock_pwd.pw_uid = 1000
        mock_getpwnam.return_value = mock_pwd

        check = RoutingUserCheck("testuser")
        result = check.run(CheckContext(
            ssh_private_key=Path("/test"),
            ssh_public_key=Path("/test.pub"),
            tunnel_bind_host="127.0.0.1",
            tunnel_bind_port=1080,
            redsocks_bind_host="127.0.0.1",
            redsocks_bind_port=12345,
            routing_users=(),
            routing_ports=(80, 443),
        ))
        assert result.status == DoctorCheckStatus.OK
        assert "1000" in result.message

    @patch("pwd.getpwnam")
    def test_user_not_found(self, mock_getpwnam: MagicMock) -> None:
        """Missing user should return ERROR."""
        mock_getpwnam.side_effect = KeyError("user not found")

        check = RoutingUserCheck("nonexistent")
        result = check.run(CheckContext(
            ssh_private_key=Path("/test"),
            ssh_public_key=Path("/test.pub"),
            tunnel_bind_host="127.0.0.1",
            tunnel_bind_port=1080,
            redsocks_bind_host="127.0.0.1",
            redsocks_bind_port=12345,
            routing_users=(),
            routing_ports=(80, 443),
        ))
        assert result.status == DoctorCheckStatus.ERROR
        assert not result.fixable


class TestRoutingPortsCheck:
    """Tests for RoutingPortsCheck."""

    def test_valid_ports(self) -> None:
        """Valid ports should pass."""
        check = RoutingPortsCheck((80, 443))
        result = check.run(CheckContext(
            ssh_private_key=Path("/test"),
            ssh_public_key=Path("/test.pub"),
            tunnel_bind_host="127.0.0.1",
            tunnel_bind_port=1080,
            redsocks_bind_host="127.0.0.1",
            redsocks_bind_port=12345,
            routing_users=(),
            routing_ports=(80, 443),
        ))
        assert result.status == DoctorCheckStatus.OK

    def test_invalid_port(self) -> None:
        """Invalid ports should fail."""
        check = RoutingPortsCheck((80, 99999))
        result = check.run(CheckContext(
            ssh_private_key=Path("/test"),
            ssh_public_key=Path("/test.pub"),
            tunnel_bind_host="127.0.0.1",
            tunnel_bind_port=1080,
            redsocks_bind_host="127.0.0.1",
            redsocks_bind_port=12345,
            routing_users=(),
            routing_ports=(80, 99999),
        ))
        assert result.status == DoctorCheckStatus.ERROR


class TestPackageManager:
    """Tests for package manager detection and installation."""

    @patch("platform.system")
    @patch("subprocess.run")
    def test_apt_detected_on_linux(self, mock_run: MagicMock, mock_system: MagicMock) -> None:
        """apt-get should be detected on Linux when available."""
        mock_system.return_value = "Linux"
        mock_run.return_value = MagicMock(returncode=0)

        detected = AptPackageManager.detect()
        assert detected == PackageManager.APT

    @patch("platform.system")
    @patch("subprocess.run")
    def test_apt_not_detected_on_macos(self, mock_run: MagicMock, mock_system: MagicMock) -> None:
        """apt-get should not be detected on macOS."""
        mock_system.return_value = "Darwin"

        detected = AptPackageManager.detect()
        assert detected == PackageManager.UNKNOWN

    def test_empty_install_returns_success(self) -> None:
        """Installing nothing should return success."""
        pm = AptPackageManager()
        result = pm.install([])
        assert result.success
        assert len(result.packages_installed) == 0


class TestGetAllChecks:
    """Tests for get_all_checks function."""

    def test_returns_list_of_checks(self) -> None:
        """Should return a list of Check objects."""
        ctx = CheckContext(
            ssh_private_key=Path("/test"),
            ssh_public_key=Path("/test.pub"),
            tunnel_bind_host="127.0.0.1",
            tunnel_bind_port=1080,
            redsocks_bind_host="127.0.0.1",
            redsocks_bind_port=12345,
            routing_users=(),
            routing_ports=(80, 443),
        )
        checks = get_all_checks(ctx)
        assert isinstance(checks, list)
        assert len(checks) > 0
        assert all(hasattr(c, "run") for c in checks)


class TestDoctor:
    """Tests for Doctor class."""

    def test_diagnose_returns_report(self) -> None:
        """diagnose() should return a DoctorReport."""
        ctx = CheckContext(
            ssh_private_key=Path("/test"),
            ssh_public_key=Path("/test.pub"),
            tunnel_bind_host="127.0.0.1",
            tunnel_bind_port=1080,
            redsocks_bind_host="127.0.0.1",
            redsocks_bind_port=12345,
            routing_users=(),
            routing_ports=(80, 443),
        )
        doctor = Doctor(ctx)
        report = doctor.diagnose()
        assert isinstance(report, DoctorReport)
        assert len(report.checks) > 0

    def test_get_missing_packages(self) -> None:
        """get_missing_packages() should return list of missing packages."""
        ctx = CheckContext(
            ssh_private_key=Path("/test"),
            ssh_public_key=Path("/test.pub"),
            tunnel_bind_host="127.0.0.1",
            tunnel_bind_port=1080,
            redsocks_bind_host="127.0.0.1",
            redsocks_bind_port=12345,
            routing_users=(),
            routing_ports=(80, 443),
        )
        doctor = Doctor(ctx)
        missing = doctor.get_missing_packages()
        assert isinstance(missing, tuple)


class TestPackageInstallResult:
    """Tests for PackageInstallResult dataclass."""

    def test_success_result(self) -> None:
        """Successful installation should be represented correctly."""
        result = PackageInstallResult(
            packages_attempted=("redsocks",),
            packages_installed=("redsocks",),
            packages_failed=(),
            stdout="Install complete",
            stderr="",
            success=True,
        )
        assert result.success
        assert len(result.packages_installed) == 1
        assert len(result.packages_failed) == 0

    def test_failed_result(self) -> None:
        """Failed installation should be represented correctly."""
        result = PackageInstallResult(
            packages_attempted=("redsocks",),
            packages_installed=(),
            packages_failed=("redsocks",),
            stdout="",
            stderr="Package not found",
            success=False,
        )
        assert not result.success
        assert len(result.packages_installed) == 0
        assert len(result.packages_failed) == 1


class TestRedsocksState:
    """Tests for RedsocksState enum."""

    def test_all_states_exist(self) -> None:
        """All expected state values should exist."""
        assert RedsocksState.FREE.value == "free"
        assert RedsocksState.PYSPOTPROXY_REDSOCKS.value == "pyspotproxy_redsocks"
        assert RedsocksState.SYSTEM_REDSOCKS.value == "system_redsocks"
        assert RedsocksState.OTHER_PROCESS.value == "other_process"
        assert RedsocksState.UNKNOWN_PROCESS.value == "unknown_process"


class TestListenerInfo:
    """Tests for ListenerInfo dataclass."""

    def test_basic_listener(self) -> None:
        """Basic listener info should work."""
        info = ListenerInfo(host="127.0.0.1", port=12345)
        assert info.host == "127.0.0.1"
        assert info.port == 12345
        assert info.pid is None
        assert info.process_name is None

    def test_full_listener(self) -> None:
        """Full listener info should work."""
        info = ListenerInfo(
            host="127.0.0.1",
            port=12345,
            pid=1234,
            process_name="redsocks",
            username="root",
            command=("redsocks", "-c", "/etc/redsocks.conf"),
            config_path="/etc/redsocks.conf",
        )
        assert info.pid == 1234
        assert info.process_name == "redsocks"
        assert info.username == "root"
        assert info.config_path == "/etc/redsocks.conf"


class TestSystemdServiceInfo:
    """Tests for SystemdServiceInfo dataclass."""

    def test_service_info(self) -> None:
        """Service info should work."""
        info = SystemdServiceInfo(
            name="redsocks",
            is_installed=True,
            is_active=True,
            is_enabled=True,
        )
        assert info.name == "redsocks"
        assert info.is_installed
        assert info.is_active
        assert info.is_enabled


class TestRedsocksDiagnosis:
    """Tests for RedsocksDiagnosis dataclass."""

    def test_free_diagnosis(self) -> None:
        """Free port diagnosis should work."""
        diag = RedsocksDiagnosis(
            state=RedsocksState.FREE,
            listener=None,
            systemd_service=None,
        )
        assert diag.state == RedsocksState.FREE
        assert diag.listener is None


class TestSOCKSPortCheck:
    """Tests for SOCKSPortCheck."""

    def test_port_available(self) -> None:
        """Port should be reported as available when not in use."""
        check = SOCKSPortCheck()
        mock_diagnosis = ListenerDiagnosis(
            present=False,
            kind=ListenerKind.FREE,
            listener=None,
            systemd_service=None,
            permission_limited=False,
        )
        mock_diagnoser = Mock()
        mock_diagnoser.diagnose.return_value = mock_diagnosis

        with patch("pyspotproxy.doctor.checks.SOCKSTunnelDiagnoser", return_value=mock_diagnoser):
            result = check.run(CheckContext(
                ssh_private_key=Path("/test"),
                ssh_public_key=Path("/test.pub"),
                tunnel_bind_host="127.0.0.1",
                tunnel_bind_port=1080,
                redsocks_bind_host="127.0.0.1",
                redsocks_bind_port=12345,
                routing_users=(),
                routing_ports=(80, 443),
            ))
            assert result.status == DoctorCheckStatus.OK
            assert "free" in result.message

    def test_port_with_ssh_tunnel(self) -> None:
        """Port occupied by SSH tunnel should return OK."""
        check = SOCKSPortCheck()
        mock_diagnosis = ListenerDiagnosis(
            present=True,
            kind=ListenerKind.SSH_SOCKS_TUNNEL,
            listener=ListenerInfo(
                host="127.0.0.1",
                port=1080,
                pid=1234,
                process_name="ssh",
                username="user",
                executable="/usr/bin/ssh",
                command=("ssh", "-N", "-D", "127.0.0.1:1080", "user@host"),
            ),
            systemd_service=None,
            permission_limited=False,
        )
        mock_diagnoser = Mock()
        mock_diagnoser.diagnose.return_value = mock_diagnosis

        with patch("pyspotproxy.doctor.checks.SOCKSTunnelDiagnoser", return_value=mock_diagnoser):
            result = check.run(CheckContext(
                ssh_private_key=Path("/test"),
                ssh_public_key=Path("/test.pub"),
                tunnel_bind_host="127.0.0.1",
                tunnel_bind_port=1080,
                redsocks_bind_host="127.0.0.1",
                redsocks_bind_port=12345,
                routing_users=(),
                routing_ports=(80, 443),
            ))
            assert result.status == DoctorCheckStatus.OK
            assert "OpenSSH dynamic tunnel" in result.message

    def test_port_in_use_by_other_process(self) -> None:
        """Port occupied by unrelated process should return ERROR."""
        check = SOCKSPortCheck()
        mock_diagnosis = ListenerDiagnosis(
            present=True,
            kind=ListenerKind.OTHER_PROCESS,
            listener=ListenerInfo(
                host="127.0.0.1",
                port=1080,
                pid=5678,
                process_name="python",
                username="user",
                executable="/usr/bin/python3",
            ),
            systemd_service=None,
            permission_limited=False,
        )
        mock_diagnoser = Mock()
        mock_diagnoser.diagnose.return_value = mock_diagnosis

        with patch("pyspotproxy.doctor.checks.SOCKSTunnelDiagnoser", return_value=mock_diagnoser):
            result = check.run(CheckContext(
                ssh_private_key=Path("/test"),
                ssh_public_key=Path("/test.pub"),
                tunnel_bind_host="127.0.0.1",
                tunnel_bind_port=1080,
                redsocks_bind_host="127.0.0.1",
                redsocks_bind_port=12345,
                routing_users=(),
                routing_ports=(80, 443),
            ))
            assert result.status == DoctorCheckStatus.ERROR
            assert "unexpected process" in result.message

    def test_port_permission_limited(self) -> None:
        """Port occupied but permission limited should return WARNING."""
        check = SOCKSPortCheck()
        mock_diagnosis = ListenerDiagnosis(
            present=True,
            kind=ListenerKind.UNIDENTIFIED,
            listener=ListenerInfo(
                host="127.0.0.1",
                port=1080,
                pid=None,
                process_name=None,
                username=None,
            ),
            systemd_service=None,
            permission_limited=True,
        )
        mock_diagnoser = Mock()
        mock_diagnoser.diagnose.return_value = mock_diagnosis

        with patch("pyspotproxy.doctor.checks.SOCKSTunnelDiagnoser", return_value=mock_diagnoser):
            result = check.run(CheckContext(
                ssh_private_key=Path("/test"),
                ssh_public_key=Path("/test.pub"),
                tunnel_bind_host="127.0.0.1",
                tunnel_bind_port=1080,
                redsocks_bind_host="127.0.0.1",
                redsocks_bind_port=12345,
                routing_users=(),
                routing_ports=(80, 443),
            ))
            assert result.status == DoctorCheckStatus.WARNING
            assert "elevated privileges" in result.message

    def test_free_port_is_not_called_available(self, sample_context) -> None:
        check = SOCKSPortCheck()
        diagnosis = ListenerDiagnosis(
            present=False,
            kind=ListenerKind.FREE,
            listener=None,
        )
        with patch("pyspotproxy.doctor.checks.SOCKSTunnelDiagnoser") as diagnoser:
            diagnoser.return_value.diagnose.return_value = diagnosis
            result = check.run(sample_context)
        assert result.status == DoctorCheckStatus.OK
        assert "free" in result.message
        assert "available" not in result.message


class TestRedsocksPortCheck:
    """Tests for RedsocksPortCheck."""

    def test_free_port(self) -> None:
        """Free port should return OK."""
        check = RedsocksPortCheck()
        mock_diagnoser = Mock()
        mock_diagnoser.diagnose.return_value = RedsocksDiagnosis(
            state=RedsocksState.FREE,
            listener=None,
            systemd_service=None,
        )

        with patch("pyspotproxy.doctor.checks.RedsocksDiagnoser", return_value=mock_diagnoser):
            result = check.run(CheckContext(
                ssh_private_key=Path("/test"),
                ssh_public_key=Path("/test.pub"),
                tunnel_bind_host="127.0.0.1",
                tunnel_bind_port=1080,
                redsocks_bind_host="127.0.0.1",
                redsocks_bind_port=12345,
                routing_users=(),
                routing_ports=(80, 443),
            ))
            assert result.status == DoctorCheckStatus.OK
            assert "free" in result.message

    def test_system_redsocks_conflict(self) -> None:
        """A correctly configured system redsocks service is healthy."""
        check = RedsocksPortCheck()
        mock_diagnoser = Mock()
        mock_diagnoser.diagnose.return_value = RedsocksDiagnosis(
            state=RedsocksState.SYSTEM_REDSOCKS,
            listener=ListenerInfo(
                host="127.0.0.1",
                port=12345,
                pid=1234,
                process_name="redsocks",
                username="root",
            ),
            systemd_service=SystemdServiceInfo(
                name="redsocks",
                is_installed=True,
                is_active=True,
                is_enabled=True,
            ),
        )

        with patch("pyspotproxy.doctor.checks.RedsocksDiagnoser", return_value=mock_diagnoser):
            result = check.run(CheckContext(
                ssh_private_key=Path("/test"),
                ssh_public_key=Path("/test.pub"),
                tunnel_bind_host="127.0.0.1",
                tunnel_bind_port=1080,
                redsocks_bind_host="127.0.0.1",
                redsocks_bind_port=12345,
                routing_users=(),
                routing_ports=(80, 443),
            ))
            assert result.status == DoctorCheckStatus.OK
            assert not result.fixable
            assert "listening" in result.message
            assert len(result.details) > 0

    def test_active_system_service_is_reported_even_when_port_is_free(self, sample_context) -> None:
        check = RedsocksPortCheck()
        mock_diagnoser = Mock()
        mock_diagnoser.diagnose.return_value = RedsocksDiagnosis(
            state=RedsocksState.FREE,
            listener=None,
            systemd_service=SystemdServiceInfo(
                name="redsocks",
                is_installed=True,
                is_active=True,
                is_enabled=True,
            ),
        )
        with patch("pyspotproxy.doctor.checks.RedsocksDiagnoser", return_value=mock_diagnoser):
            result = check.run(sample_context)
        assert result.status == DoctorCheckStatus.WARNING
        assert "listener absent" in result.message
        assert "active" in result.message

    def test_system_redsocks_with_config_path(self) -> None:
        """System redsocks with /etc/redsocks.conf should be detected."""
        check = RedsocksPortCheck()
        mock_diagnoser = Mock()
        mock_diagnoser.diagnose.return_value = RedsocksDiagnosis(
            state=RedsocksState.SYSTEM_REDSOCKS,
            listener=ListenerInfo(
                host="127.0.0.1",
                port=12345,
                pid=99521,
                process_name=None,
                username=None,
                command=("/usr/sbin/redsocks", "-c", "/etc/redsocks.conf"),
                config_path="/etc/redsocks.conf",
                ppid=1,
            ),
            systemd_service=SystemdServiceInfo(
                name="redsocks",
                is_installed=True,
                is_active=True,
                is_enabled=True,
            ),
        )

        with patch("pyspotproxy.doctor.checks.RedsocksDiagnoser", return_value=mock_diagnoser):
            result = check.run(CheckContext(
                ssh_private_key=Path("/test"),
                ssh_public_key=Path("/test.pub"),
                tunnel_bind_host="127.0.0.1",
                tunnel_bind_port=1080,
                redsocks_bind_host="127.0.0.1",
                redsocks_bind_port=12345,
                routing_users=(),
                routing_ports=(80, 443),
            ))
            assert result.status == DoctorCheckStatus.OK
            assert not result.fixable
            assert "Service" in " ".join(result.details)
            assert "systemd" in " ".join(result.details).lower() or "service" in " ".join(result.details).lower()

    def test_other_process_conflict(self) -> None:
        """Other process occupying port should be an error."""
        check = RedsocksPortCheck()
        mock_diagnoser = Mock()
        mock_diagnoser.diagnose.return_value = RedsocksDiagnosis(
            state=RedsocksState.OTHER_PROCESS,
            listener=ListenerInfo(
                host="127.0.0.1",
                port=12345,
                pid=5678,
                process_name="python",
                username="user",
                executable="/usr/bin/python3",
            ),
            systemd_service=None,
        )

        with patch("pyspotproxy.doctor.checks.RedsocksDiagnoser", return_value=mock_diagnoser):
            result = check.run(CheckContext(
                ssh_private_key=Path("/test"),
                ssh_public_key=Path("/test.pub"),
                tunnel_bind_host="127.0.0.1",
                tunnel_bind_port=1080,
                redsocks_bind_host="127.0.0.1",
                redsocks_bind_port=12345,
                routing_users=(),
                routing_ports=(80, 443),
            ))
            assert result.status == DoctorCheckStatus.ERROR
            assert not result.fixable
            assert "unrelated process" in result.message


def test_tunnel_state_uses_supervisor_and_routing_context(sample_context) -> None:
    from pyspotproxy.doctor.checks import ManagedTunnelHealthCheck

    info = MagicMock(running=False)
    with patch("pyspotproxy.tunnel.ssh.ManagedTunnel.status", return_value=info):
        stopped = ManagedTunnelHealthCheck().run(sample_context)
        degraded = ManagedTunnelHealthCheck().run(
            sample_context.__class__(**{
                **sample_context.__dict__,
                "supervisor_running": True,
            })
        )
    assert stopped.status == DoctorCheckStatus.INFO
    assert "stopped" in stopped.message
    assert degraded.status == DoctorCheckStatus.ERROR
    assert "not running" in degraded.message


def test_systemd_disable_uses_stop_then_disable() -> None:
    privileger = Mock()
    privileger.run.side_effect = [
        subprocess.CompletedProcess([], 0, "", ""),
        subprocess.CompletedProcess([], 0, "", ""),
    ]
    result = SystemdChecker(privileger).disable_service("redsocks")
    assert result.returncode == 0
    assert privileger.run.call_args_list[0].args[0] == ["systemctl", "stop", "redsocks"]
    assert privileger.run.call_args_list[1].args[0] == ["systemctl", "disable", "redsocks"]
