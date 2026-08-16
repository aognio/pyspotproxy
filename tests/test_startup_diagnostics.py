import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from pyspotproxy.diagnostics import diagnose_startup_failure


def test_startup_diagnosis_includes_state_process_and_log_tail(tmp_path: Path) -> None:
    log_path = tmp_path / "pyspotproxy.log"
    log_path.write_text("DEBUG phase\nERROR Tunnel readiness timeout\n")
    state_path = tmp_path / "state.json"
    state_path.write_text(json.dumps({
        "phase": "STARTING_TUNNEL",
        "iteration": 1,
        "last_progress": 100.0,
        "last_progress_at": 100.0,
        "last_completed_phase": "WAITING_FOR_SSH",
        "updated_at": 100.0,
    }))
    paths = SimpleNamespace(
        supervisor_state=state_path,
        supervisor_log=log_path,
        supervisor_lock=tmp_path / "supervisor.lock",
        supervisor_pid=tmp_path / "supervisor.pid",
        control_socket=tmp_path / "control.sock",
    )
    config = object()
    snapshot = SimpleNamespace(
        vm=SimpleNamespace(state=SimpleNamespace(value="healthy"), public_ip="34.1.2.3"),
        tunnel=SimpleNamespace(state=SimpleNamespace(value="missing"), pid=None),
        redsocks=SimpleNamespace(state=SimpleNamespace(value="healthy")),
        routing=SimpleNamespace(state=SimpleNamespace(value="missing")),
        supervisor_running=True,
    )
    with patch("pyspotproxy.diagnostics.get_runtime_paths", return_value=paths):
        with patch("pyspotproxy.runtime.get_runtime_paths", return_value=paths):
            with patch("pyspotproxy.diagnostics.time.time", return_value=101.0):
                with patch("pyspotproxy.diagnostics.os.kill"):
                    with patch("pyspotproxy.reconcile.Reconciler", return_value=SimpleNamespace(inspect=lambda: snapshot)):
                        with patch("subprocess.run", return_value=SimpleNamespace(stdout="", stderr="", returncode=0)):
                            result = diagnose_startup_failure(config, 123, "partial")

    assert "STARTING_TUNNEL" in result
    assert "WAITING_FOR_SSH" in result
    assert "Tunnel readiness timeout" in result
    assert "anonymous startup pipe" in result
    assert "Control socket" in result
