"""Consistent SQLite backup and restore operations for the local application database."""

import sqlite3
from pathlib import Path

from permissionguard.config import DATABASE_PATH
from permissionguard.database.connection import SessionLocal, engine, initialize_database
from permissionguard.database.models import AuditLog, User
from permissionguard.security.access_control import require_admin


def _check_database(path: Path) -> None:
    try:
        with sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True) as database:
            result = database.execute("PRAGMA integrity_check").fetchone()
            tables = {
                row[0]
                for row in database.execute("SELECT name FROM sqlite_master WHERE type='table'")
            }
    except sqlite3.DatabaseError as exc:
        raise ValueError("The selected file is not a readable SQLite database") from exc
    if not result or result[0] != "ok":
        raise ValueError("SQLite integrity check failed")
    required = {"users", "applications", "scans", "settings"}
    if not required.issubset(tables):
        raise ValueError("The selected database is not a PermissionGuard database")


def _authorize(actor_id: int, backup: Path | None = None) -> None:
    with SessionLocal() as session:
        actor = session.get(User, actor_id)
        require_admin(actor, session)
    if backup is not None:
        try:
            with sqlite3.connect(f"{backup.as_uri()}?mode=ro", uri=True) as database:
                admin = database.execute(
                    "SELECT 1 FROM users WHERE id=? AND role='admin' AND account_status='active'",
                    (actor_id,),
                ).fetchone()
        except sqlite3.DatabaseError as exc:
            raise ValueError("The selected backup has no valid administrator account") from exc
        if admin is None:
            raise PermissionError("Your active administrator account is not present in that backup")


def backup_database(
    destination: str | Path, actor_id: int, source: str | Path = DATABASE_PATH
) -> Path:
    """Write a transactionally consistent SQLite snapshot to destination."""
    source_path = Path(source).resolve()
    destination_path = Path(destination).resolve()
    _authorize(actor_id)
    if not source_path.is_file():
        raise FileNotFoundError("PermissionGuard database does not exist yet")
    if source_path == destination_path:
        raise ValueError("Choose a different file for the backup")
    destination_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with (
            sqlite3.connect(source_path) as source_db,
            sqlite3.connect(destination_path) as destination_db,
        ):
            source_db.backup(destination_db)
    except sqlite3.DatabaseError as exc:
        raise ValueError("Could not create the database backup") from exc
    _check_database(destination_path)
    return destination_path


def restore_database(
    backup: str | Path, actor_id: int, destination: str | Path = DATABASE_PATH
) -> Path:
    """Replace the active database from a validated SQLite backup."""
    backup_path = Path(backup).resolve()
    destination_path = Path(destination).resolve()
    if not backup_path.is_file():
        raise FileNotFoundError("Backup file does not exist")
    if backup_path == destination_path:
        raise ValueError("Select a separate backup file")
    _check_database(backup_path)
    _authorize(actor_id, backup_path)
    destination_path.parent.mkdir(parents=True, exist_ok=True)

    # Dispose pooled handles so the restored file is seen by all future sessions.
    engine.dispose()
    try:
        with (
            sqlite3.connect(backup_path) as source_db,
            sqlite3.connect(destination_path) as destination_db,
        ):
            source_db.backup(destination_db)
        initialize_database()
        _check_database(destination_path)
        with SessionLocal() as session:
            session.add(
                AuditLog(
                    user_id=actor_id,
                    action="database.restored",
                    details="A validated local database backup was restored.",
                )
            )
            session.commit()
    except Exception:
        engine.dispose()
        raise
    return destination_path
