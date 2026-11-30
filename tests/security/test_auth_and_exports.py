import pytest

from permissionguard.database.models import User
from permissionguard.security.access_control import AuthorizationError
from permissionguard.security.passwords import hash_password, verify_password
from permissionguard.services.auth_service import AuthService
from permissionguard.services.report_service import _safe_csv


def test_argon_hash_and_password_minimum():
    with pytest.raises(ValueError):
        hash_password("short")
    encoded = hash_password("a secure password 2026")
    assert encoded.startswith("$argon2id$") and verify_password(encoded, "a secure password 2026")
    assert not verify_password(encoded, "incorrect")


def test_initial_admin_and_login(session):
    service = AuthService(session)
    assert service.needs_setup()
    admin = service.create_initial_admin("owner", "a sufficiently long password")
    assert (
        not service.needs_setup()
        and service.login("owner", "a sufficiently long password").id == admin.id
    )
    assert session.query(User).one().password_hash != "a sufficiently long password"


def test_lockout_after_failed_attempts(session):
    service = AuthService(session)
    service.create_initial_admin("owner", "a sufficiently long password")
    for _ in range(5):
        assert service.login("owner", "wrong password") is None
    assert service.login("owner", "a sufficiently long password") is None


def test_admin_authorization_is_backend_enforced(session):
    service = AuthService(session)
    admin = service.create_initial_admin("owner", "a sufficiently long password")
    analyst = User(
        username="analyst",
        email="",
        password_hash=hash_password("another safe password"),
        role="analyst",
    )
    session.add(analyst)
    session.commit()
    with pytest.raises(AuthorizationError):
        service.register(analyst, "intruder", "another safe password")
    assert service.register(admin, "newuser", "another safe password").role == "analyst"


@pytest.mark.parametrize(
    "value", ["=1+1", "+cmd|' /C calc'!A0", "-2+3", "@SUM(A1:A2)", "normal text"]
)
def test_csv_formula_prefix_sanitized(value):
    safe = _safe_csv(value)
    assert safe.startswith("'") if value[:1] in "=+-@\t\r" else safe == value


def test_parser_timeout_becomes_safe_analysis_error(tmp_path, monkeypatch):
    import zipfile
    import subprocess

    from permissionguard.core.apk_analyzer import analyze_apk, APKAnalysisError

    path = tmp_path / "timeout.apk"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"<manifest />")

    class StuckProcess:
        returncode = None

        def __init__(self, *args, **kwargs):
            self.terminated = False

        def poll(self):
            return self.returncode

        def communicate(self, timeout=None):
            if self.terminated:
                self.returncode = -1
                return "", ""
            raise subprocess.TimeoutExpired("parser", timeout)

        def terminate(self):
            self.terminated = True

        def kill(self):
            self.terminated = True

    monkeypatch.setattr("permissionguard.core.apk_analyzer.subprocess.Popen", StuckProcess)
    with pytest.raises(APKAnalysisError, match="time limit"):
        analyze_apk(path, timeout_seconds=1)


def test_parser_cancellation_terminates_child(tmp_path, monkeypatch):
    import subprocess
    import zipfile
    from threading import Event

    from permissionguard.core.apk_analyzer import ScanCancelled, analyze_apk

    path = tmp_path / "cancel.apk"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"<manifest />")

    class RunningProcess:
        returncode = None

        def __init__(self, *args, **kwargs):
            self.terminated = False

        def poll(self):
            return self.returncode

        def communicate(self, timeout=None):
            if self.terminated:
                self.returncode = -1
                return "", ""
            raise subprocess.TimeoutExpired("parser", timeout)

        def terminate(self):
            self.terminated = True

        def kill(self):
            self.terminated = True

    process = RunningProcess()
    monkeypatch.setattr(
        "permissionguard.core.apk_analyzer.subprocess.Popen",
        lambda *args, **kwargs: process,
    )
    cancel = Event()
    cancel.set()
    with pytest.raises(ScanCancelled):
        analyze_apk(path, timeout_seconds=1, cancel_event=cancel)
    assert process.terminated


def test_frozen_parser_dispatch_uses_application_executable(tmp_path, monkeypatch):
    import sys
    from pathlib import Path

    from permissionguard.core.apk_analyzer import _parser_command

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", r"C:\Program Files\PermissionGuard.exe")
    apk = Path(tmp_path) / "sample.apk"
    assert _parser_command(Path("parser.py"), apk) == [
        r"C:\Program Files\PermissionGuard.exe",
        "--pg-parser",
        str(apk),
    ]
