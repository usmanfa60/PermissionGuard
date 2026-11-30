import hashlib
import re
import secrets
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, func, select

from permissionguard.database.models import AuditLog, RecoveryCode, User
from permissionguard.security.passwords import hash_password, verify_password

MAX_FAILURES = 5
LOCK_MINUTES = 15


class AuthService:
    def __init__(self, session):
        self.session = session

    def needs_setup(self):
        return self.session.scalar(select(func.count()).select_from(User)) == 0

    def create_initial_admin(self, username, password, email=""):
        if not self.needs_setup():
            raise PermissionError("Initial setup is already complete")
        username, email = _validate_account_details(username, email)
        user = User(
            username=username,
            email=email,
            password_hash=hash_password(password),
            role="admin",
        )
        self.session.add(user)
        self.session.commit()
        return user

    def register(self, actor, username, password, email="", role="analyst"):
        from permissionguard.security.access_control import require_admin

        require_admin(actor, self.session)
        if role not in {"admin", "analyst"}:
            raise ValueError("Invalid account details")
        username, email = _validate_account_details(username, email)
        user = User(
            username=username,
            email=email,
            password_hash=hash_password(password),
            role=role,
        )
        self.session.add(user)
        self.session.commit()
        self.audit(actor.id, "user.created", username)
        return user

    def login(self, username, password):
        if not isinstance(username, str) or not isinstance(password, str) or len(password) > 256:
            return None
        user = self.session.scalar(select(User).where(User.username == username.strip()))
        now = datetime.now(UTC)
        if user is None or user.account_status != "active":
            return None
        locked = user.locked_until
        if locked and locked.replace(tzinfo=UTC) > now:
            return None
        if not verify_password(user.password_hash, password):
            user.failed_login_attempts += 1
            if user.failed_login_attempts >= MAX_FAILURES:
                user.locked_until = now + timedelta(minutes=LOCK_MINUTES)
                user.failed_login_attempts = 0
            self.session.commit()
            return None
        user.failed_login_attempts, user.locked_until, user.last_login = 0, None, now
        self.session.commit()
        self.audit(user.id, "auth.login", "success")
        return user

    def change_password(self, actor, current_password, new_password):
        user = self.session.get(User, actor.id)
        if user is None or user.account_status != "active":
            raise PermissionError("An active account is required")
        if not verify_password(user.password_hash, current_password):
            raise PermissionError("Current password is incorrect")
        user.password_hash = hash_password(new_password)
        self.session.commit()
        self.audit(user.id, "auth.password_changed", "")

    def update_profile(self, actor, email):
        user = self.session.get(User, actor.id)
        if user is None or user.account_status != "active":
            raise PermissionError("An active account is required")
        _, email = _validate_account_details(user.username, email)
        user.email = email
        self.session.commit()
        self.audit(user.id, "profile.updated", "email_updated")

    def generate_recovery_codes(self, actor, count=8):
        if isinstance(count, bool) or not isinstance(count, int) or not 1 <= count <= 20:
            raise ValueError("Recovery-code count must be between 1 and 20")
        user = self.session.get(User, actor.id)
        if user is None or user.account_status != "active":
            raise PermissionError("An active account is required")
        self.session.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user.id))
        codes = [secrets.token_hex(16).upper() for _ in range(count)]
        for code in codes:
            salt = secrets.token_bytes(16)
            self.session.add(
                RecoveryCode(
                    user_id=user.id,
                    salt=salt,
                    code_hash=_recovery_hash(code, salt),
                )
            )
        self.session.commit()
        self.audit(user.id, "auth.recovery_codes_rotated", f"count={count}")
        return codes

    def recover_password(self, username, recovery_code, new_password):
        if not isinstance(username, str) or not isinstance(recovery_code, str):
            return False
        user = self.session.scalar(select(User).where(User.username == username.strip()))
        if user is None or user.account_status != "active":
            return False
        supplied = recovery_code.strip().replace("-", "").upper()
        rows = list(
            self.session.scalars(select(RecoveryCode).where(RecoveryCode.user_id == user.id))
        )
        matched = None
        for row in rows:
            candidate = _recovery_hash(supplied, row.salt)
            if secrets.compare_digest(candidate, row.code_hash):
                matched = row
        if matched is None:
            return False
        user.password_hash = hash_password(new_password)
        self.session.delete(matched)
        user.failed_login_attempts = 0
        user.locked_until = None
        self.session.commit()
        self.audit(user.id, "auth.password_recovered", "one_time_code_used")
        return True

    def audit(self, user_id, action, details=""):
        self.session.add(AuditLog(user_id=user_id, action=action, details=details[:1000]))
        self.session.commit()


def _recovery_hash(code, salt):
    return hashlib.scrypt(code.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)


def _validate_account_details(username, email):
    username = str(username or "").strip()
    email = str(email or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,64}", username):
        raise ValueError(
            "Username must be 3-64 characters: letters, numbers, dot, dash, or underscore"
        )
    email_pattern = r"[^\s@]+@[^\s@]+\.[^\s@]+"
    if len(email) > 254 or (email and not re.fullmatch(email_pattern, email)):
        raise ValueError("Enter a valid email address or leave the email empty")
    return username, email
