"""Tests for the Supervisor module."""

import signal
import time
import threading
from unittest.mock import MagicMock, patch
import pytest

from pyspotproxy.supervisor import (
    Supervisor,
    is_supervisor_running,
    ensure_single_supervisor,
    release_supervisor_lock,
)


@pytest.fixture
def mock_runtime_paths():
    """Mock runtime paths for supervisor."""
    paths = MagicMock()
    paths.supervisor_pid = MagicMock()
    paths.supervisor_lock = MagicMock()
    paths.base_dir = MagicMock()
    paths.base_dir.exists.return_value = True
    return paths


class TestSupervisor:
    """Tests for Supervisor class."""

    def test_supervisor_starts_and_stops_cleanly(self, mock_runtime_paths) -> None:
        """Supervisor should run one iteration and stop cleanly."""
        mock_config = MagicMock()
        mock_config.monitoring.interval = 0

        reconciler = MagicMock()
        def reconcile_once(**kwargs):
            supervisor.stop()
            return MagicMock(success=True, message="OK")

        reconciler.reconcile_full.side_effect = reconcile_once

        with patch("pyspotproxy.supervisor.Reconciler", return_value=reconciler):
            with patch("pyspotproxy.runtime.get_runtime_paths", return_value=mock_runtime_paths):
                supervisor = Supervisor(mock_config, interval=0)
                exit_code = supervisor.run()

                assert exit_code == 0
                reconciler.reconcile_full.assert_called()

    def test_supervisor_handles_reconciliation_error(self, mock_runtime_paths) -> None:
        """Supervisor should continue running after reconciliation error."""
        from pyspotproxy.reconcile import ReconciliationError

        mock_config = MagicMock()
        mock_config.monitoring.interval = 0

        reconciler = MagicMock()
        def fail_once(**kwargs):
            supervisor.stop()
            raise ReconciliationError("test error")

        reconciler.reconcile_full.side_effect = fail_once

        with patch("pyspotproxy.supervisor.Reconciler", return_value=reconciler):
            with patch("pyspotproxy.runtime.get_runtime_paths", return_value=mock_runtime_paths):
                supervisor = Supervisor(mock_config, interval=0)
                exit_code = supervisor.run()

                assert exit_code == 1

    def test_supervisor_stop_signals_loop(self, mock_runtime_paths) -> None:
        """supervisor.stop() should signal the loop to exit."""
        mock_config = MagicMock()
        mock_config.monitoring.interval = 999

        reconciler = MagicMock()
        reconciler.reconcile_full.side_effect = lambda **kwargs: (
            __import__("time").sleep(0.01) or MagicMock(success=True, message="ok")
        )

        with patch("pyspotproxy.supervisor.Reconciler", return_value=reconciler):
            with patch("pyspotproxy.runtime.get_runtime_paths", return_value=mock_runtime_paths):
                supervisor = Supervisor(mock_config)

                t = threading.Thread(target=supervisor.run)
                t.start()
                time.sleep(0.05)
                supervisor.stop()
                t.join(timeout=2)

                assert not t.is_alive()
                assert reconciler.reconcile_full.call_count <= 3


class TestConcurrency:
    """Tests for concurrency control."""

    def test_ensure_single_supervisor_returns_false_when_running(self, mock_runtime_paths) -> None:
        """ensure_single_supervisor() should return False when supervisor is already running."""
        with patch("pyspotproxy.supervisor.is_supervisor_running", return_value=True):
            with patch("pyspotproxy.runtime.get_runtime_paths", return_value=mock_runtime_paths):
                result = ensure_single_supervisor()
                assert result is False

    def test_ensure_single_supervisor_returns_true_when_not_running(self, mock_runtime_paths) -> None:
        """ensure_single_supervisor() should return True and create lock when not running."""
        mock_runtime_paths.supervisor_lock.exists.return_value = False

        with patch("pyspotproxy.supervisor.is_supervisor_running", return_value=False):
            with patch("pyspotproxy.runtime.get_runtime_paths", return_value=mock_runtime_paths):
                result = ensure_single_supervisor()
                assert result is True
                mock_runtime_paths.supervisor_lock.write_text.assert_called()

    def test_is_supervisor_running_returns_false_for_nonexistent_pid(self, mock_runtime_paths) -> None:
        """is_supervisor_running() should return False when PID file doesn't exist."""
        mock_runtime_paths.supervisor_pid.exists.return_value = False

        with patch("pyspotproxy.runtime.get_runtime_paths", return_value=mock_runtime_paths):
            assert is_supervisor_running() is False

    def test_is_supervisor_running_clears_stale_pid_file(self, mock_runtime_paths) -> None:
        """is_supervisor_running() should clear stale PID file for dead process."""
        import os

        mock_runtime_paths.supervisor_pid.exists.return_value = True
        mock_runtime_paths.supervisor_pid.read_text.return_value = "999999"

        with patch("pyspotproxy.runtime.get_runtime_paths", return_value=mock_runtime_paths):
            with patch("os.kill", side_effect=ProcessLookupError):
                result = is_supervisor_running()

                assert result is False
                mock_runtime_paths.supervisor_pid.unlink.assert_called()
