"""Tests for the runtime module."""

import os
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest

from pyspotproxy.runtime import (
    RuntimeError,
    RuntimePaths,
    _ensure_runtime_dir,
    _get_fallback_runtime_dir,
    _is_safe_runtime_dir,
    get_runtime_dir,
    get_runtime_paths,
    is_pyspotproxy_owned_config_path,
)


class TestGetRuntimeDir:
    """Tests for get_runtime_dir function."""

    def test_prefers_xdg_runtime_dir(self) -> None:
        """Should prefer XDG_RUNTIME_DIR when set and valid."""
        with tempfile.TemporaryDirectory() as tmpdir:
            env = {"XDG_RUNTIME_DIR": tmpdir}
            runtime_dir = get_runtime_dir(env)

            expected = Path(tmpdir) / "pyspotproxy"
            assert runtime_dir == expected
            assert runtime_dir.is_dir()

    def test_creates_pyspotproxy_subdirectory(self) -> None:
        """Should create pyspotproxy subdirectory in XDG_RUNTIME_DIR."""
        with tempfile.TemporaryDirectory() as tmpdir:
            xdg_dir = Path(tmpdir) / "xdg"
            xdg_dir.mkdir()
            env = {"XDG_RUNTIME_DIR": str(xdg_dir)}

            runtime_dir = get_runtime_dir(env)

            expected = xdg_dir / "pyspotproxy"
            assert runtime_dir == expected
            assert runtime_dir.is_dir()
            assert runtime_dir.exists()

    def test_falls_back_when_xdg_not_set(self) -> None:
        """Should fall back to /tmp when XDG_RUNTIME_DIR is not set."""
        env = {"HOME": "/home/test"}

        with patch.dict(os.environ, env, clear=True):
            fallback = _get_fallback_runtime_dir(env)

        uid = os.getuid()
        assert str(fallback) == f"/tmp/pyspotproxy-{uid}"

    def test_falls_back_when_xdg_not_a_directory(self) -> None:
        """Should fall back when XDG_RUNTIME_DIR is set but not a directory."""
        with tempfile.NamedTemporaryFile() as f:
            env = {"XDG_RUNTIME_DIR": f.name}

            fallback = _get_fallback_runtime_dir(env)

        uid = os.getuid()
        assert str(fallback) == f"/tmp/pyspotproxy-{uid}"

    def test_raises_when_cannot_create(self) -> None:
        """Should raise RuntimeError when directory cannot be created."""
        original_mkdir = Path.mkdir
        def mock_mkdir(self, mode=0o777, parents=False, exist_ok=False):
            raise PermissionError("Permission denied")
        try:
            Path.mkdir = mock_mkdir
            env = {"XDG_RUNTIME_DIR": "/some/path"}
            with pytest.raises(RuntimeError, match="Cannot create runtime directory"):
                get_runtime_dir(env)
        finally:
            Path.mkdir = original_mkdir


class TestIsSafeRuntimeDir:
    """Tests for _is_safe_runtime_dir function."""

    def test_safe_directory_owned_by_user(self) -> None:
        """Should return True for directory owned by current user."""
        with tempfile.TemporaryDirectory() as tmpdir:
            test_dir = Path(tmpdir) / "test"
            test_dir.mkdir(mode=0o700)

            assert _is_safe_runtime_dir(test_dir)

    def test_unsafe_when_world_writable(self) -> None:
        """Should return False for world-writable directory."""
        with tempfile.TemporaryDirectory() as tmpdir:
            test_dir = Path(tmpdir) / "test"
            test_dir.mkdir(mode=0o777)

            assert not _is_safe_runtime_dir(test_dir)

    def test_unsafe_when_group_writable(self) -> None:
        """Should return False for group-writable directory."""
        with tempfile.TemporaryDirectory() as tmpdir:
            test_dir = Path(tmpdir) / "test"
            test_dir.mkdir(mode=0o770)

            assert not _is_safe_runtime_dir(test_dir)

    def test_unsafe_when_owned_by_different_user(self) -> None:
        """Should return False for directory owned by different user."""
        with tempfile.TemporaryDirectory() as tmpdir:
            test_dir = Path(tmpdir) / "test"
            test_dir.mkdir(mode=0o700)

            original_stat = test_dir.stat()

            class MockStatResult:
                def __init__(self, orig, uid):
                    self.st_uid = uid
                    self.st_mode = orig.st_mode

            with patch.object(Path, "stat", return_value=MockStatResult(original_stat, 99999)):
                assert not _is_safe_runtime_dir(test_dir)


class TestEnsureRuntimeDir:
    """Tests for _ensure_runtime_dir function."""

    def test_creates_missing_directory(self) -> None:
        """Should create directory if it doesn't exist."""
        with tempfile.TemporaryDirectory() as tmpdir:
            runtime_dir = Path(tmpdir) / "subdir" / "pyspotproxy"

            _ensure_runtime_dir(runtime_dir)

            assert runtime_dir.exists()
            assert runtime_dir.is_dir()

    def test_reuses_existing_safe_directory(self) -> None:
        """Should reuse existing safe directory."""
        with tempfile.TemporaryDirectory() as tmpdir:
            runtime_dir = Path(tmpdir) / "pyspotproxy"
            runtime_dir.mkdir(mode=0o700)

            _ensure_runtime_dir(runtime_dir)

            assert runtime_dir.exists()

    def test_raises_when_not_a_directory(self) -> None:
        """Should raise RuntimeError when path exists but is not a directory."""
        with tempfile.TemporaryDirectory() as tmpdir:
            runtime_path = Path(tmpdir) / "file"
            runtime_path.write_text("not a directory")

            with pytest.raises(RuntimeError, match="not a directory"):
                _ensure_runtime_dir(runtime_path)


class TestGetRuntimePaths:
    """Tests for get_runtime_paths function."""

    def test_returns_expected_paths(self) -> None:
        """Should return RuntimePaths with expected subpaths."""
        with tempfile.TemporaryDirectory() as tmpdir:
            env = {"XDG_RUNTIME_DIR": tmpdir}
            paths = get_runtime_paths(env)

            assert isinstance(paths, RuntimePaths)
            assert paths.base_dir == Path(tmpdir) / "pyspotproxy"
            assert paths.redsocks_config == paths.base_dir / "redsocks.conf"
            assert paths.redsocks_pid == paths.base_dir / "redsocks.pid"
            assert paths.supervisor_log == paths.base_dir / "pyspotproxy.log"


class TestIsPyspotproxyOwnedConfigPath:
    """Tests for is_pyspotproxy_owned_config_path function."""

    def test_none_returns_false(self) -> None:
        """Should return False for None."""
        assert not is_pyspotproxy_owned_config_path(None)

    def test_xdg_runtime_path(self) -> None:
        """Should return True for XDG runtime path."""
        with tempfile.TemporaryDirectory() as tmpdir:
            runtime_dir = Path(tmpdir) / "pyspotproxy"
            runtime_dir.mkdir()

            with patch("pyspotproxy.runtime.get_runtime_dir", return_value=runtime_dir):
                assert is_pyspotproxy_owned_config_path(
                    str(runtime_dir / "redsocks.conf")
                )

    def test_run_spotproxy_path(self) -> None:
        """Should return True for /run/pyspotproxy path."""
        with tempfile.TemporaryDirectory() as tmpdir:
            runtime_dir = Path(tmpdir)
            with patch("pyspotproxy.runtime.get_runtime_dir", return_value=runtime_dir):
                assert is_pyspotproxy_owned_config_path(
                    "/run/pyspotproxy/redsocks.conf"
                )

    def test_etc_redsocks_returns_false(self) -> None:
        """Should return False for /etc/redsocks.conf."""
        with tempfile.TemporaryDirectory() as tmpdir:
            runtime_dir = Path(tmpdir)
            with patch("pyspotproxy.runtime.get_runtime_dir", return_value=runtime_dir):
                assert not is_pyspotproxy_owned_config_path(
                    "/etc/redsocks.conf"
                )
