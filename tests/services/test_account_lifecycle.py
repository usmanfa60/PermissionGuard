import pytest

from permissionguard.database.models import RecoveryCode
from permissionguard.security.access_control import AuthorizationError
from permissionguard.services.admin_service import AdminService
from permissionguard.services.auth_service import AuthService
from permissionguard.services.settings_service import DEFAULTS, SettingsService


def test_recovery_codes_are_salted_hashed_and_one_time(session):
    auth = AuthService(session)
    admin = auth.create_initial_admin("owner", "a sufficiently long password")
    codes = auth.generate_recovery_codes(admin, count=2)
    rows = list(session.query(RecoveryCode).filter_by(user_id=admin.id))
    assert len(codes) == len(rows) == 2
    assert all(row.salt and row.code_hash != code.encode() for row, code in zip(rows, codes))

    assert auth.recover_password("owner", codes[0], "the replacement password 2026")
    assert auth.login("owner", "the replacement password 2026").id == admin.id
    assert not auth.recover_password("owner", codes[0], "another replacement password")


def test_password_change_requires_current_password(session):
    auth = AuthService(session)
    admin = auth.create_initial_admin("owner", "a sufficiently long password")
    with pytest.raises(PermissionError, match="Current password"):
        auth.change_password(admin, "incorrect current password", "a new secure password")
    auth.change_password(admin, "a sufficiently long password", "a new secure password")
    assert auth.login("owner", "a new secure password").id == admin.id


def test_last_admin_protection_and_stale_role_recheck(session):
    auth = AuthService(session)
    first_admin = auth.create_initial_admin("owner", "a sufficiently long password")
    admin_service = AdminService(session)
    with pytest.raises(ValueError, match="own account"):
        admin_service.set_status(first_admin, first_admin.id, "inactive")
    with pytest.raises(ValueError, match="last active administrator"):
        admin_service.set_role(first_admin, first_admin.id, "analyst")

    second_admin = auth.register(first_admin, "second_admin", "another safe password", role="admin")
    admin_service.set_role(first_admin, first_admin.id, "analyst")
    with pytest.raises(AuthorizationError):
        admin_service.list_users(first_admin)
    assert second_admin.role == "admin"


def test_settings_reset_restores_defaults(session):
    settings = SettingsService(session)
    admin = AuthService(session).create_initial_admin("owner", "a sufficiently long password")
    settings.set("theme", "light", user_id=admin.id)
    settings.set("max_apk_mb", 32, user_id=admin.id)
    restored = settings.reset(user_id=admin.id)
    assert restored == DEFAULTS


def test_admin_database_backup_and_restore(tmp_path, monkeypatch):
    from sqlalchemy.orm import sessionmaker

    import permissionguard.services.database_service as database_service
    from permissionguard.database.connection import make_engine
    from permissionguard.database.models import Application, AuditLog, Base, User

    active_path = tmp_path / "active.sqlite3"
    source_path = tmp_path / "source.sqlite3"
    backup_path = tmp_path / "backup.sqlite3"
    active_engine = make_engine(active_path)
    source_engine = make_engine(source_path)
    Base.metadata.create_all(active_engine)
    Base.metadata.create_all(source_engine)
    active_sessions = sessionmaker(bind=active_engine, expire_on_commit=False)
    source_sessions = sessionmaker(bind=source_engine, expire_on_commit=False)

    try:
        with active_sessions() as session:
            session.add(
                User(
                    id=1,
                    username="owner",
                    email="",
                    password_hash="unused",
                    role="admin",
                    account_status="active",
                )
            )
            session.add(
                Application(app_name="Current", package_name="org.current", sha256="b" * 64)
            )
            session.commit()
        with source_sessions() as session:
            session.add(
                User(
                    id=1,
                    username="owner",
                    email="",
                    password_hash="unused",
                    role="admin",
                    account_status="active",
                )
            )
            session.add(Application(app_name="Backup", package_name="org.backup", sha256="a" * 64))
            session.commit()

        monkeypatch.setattr(database_service, "SessionLocal", active_sessions)
        monkeypatch.setattr(database_service, "engine", active_engine)
        monkeypatch.setattr(
            database_service,
            "initialize_database",
            lambda: Base.metadata.create_all(active_engine),
        )
        database_service.backup_database(backup_path, actor_id=1, source=source_path)
        database_service.restore_database(backup_path, actor_id=1, destination=active_path)

        with active_sessions() as session:
            assert [row.package_name for row in session.query(Application).all()] == ["org.backup"]
            assert session.query(AuditLog).filter_by(action="database.restored").count() == 1
    finally:
        active_engine.dispose()
        source_engine.dispose()
