from sqlalchemy import func, select

from permissionguard.database.models import AuditLog, User
from permissionguard.security.access_control import require_admin


class AdminService:
    def __init__(self, session):
        self.session = session

    def list_users(self, actor):
        require_admin(actor, self.session)
        return list(self.session.scalars(select(User).order_by(User.username)))

    def list_audit(self, actor, limit=500):
        require_admin(actor, self.session)
        return list(
            self.session.scalars(select(AuditLog).order_by(AuditLog.timestamp.desc()).limit(limit))
        )

    def set_role(self, actor, user_id, role):
        require_admin(actor, self.session)
        if role not in {"admin", "analyst"}:
            raise ValueError("Role must be admin or analyst")
        user = self._target(user_id)
        if user.role == "admin" and user.account_status == "active" and role != "admin":
            self._require_another_admin(user.id)
        previous = user.role
        user.role = role
        self.session.commit()
        self._audit(actor.id, "admin.role_changed", f"user_id={user.id} {previous}->{role}")

    def set_status(self, actor, user_id, status):
        require_admin(actor, self.session)
        if status not in {"active", "inactive"}:
            raise ValueError("Status must be active or inactive")
        user = self._target(user_id)
        if user.id == actor.id and status != "active":
            raise ValueError("You cannot deactivate your own account")
        if user.role == "admin" and user.account_status == "active" and status != "active":
            self._require_another_admin(user.id)
        previous = user.account_status
        user.account_status = status
        user.failed_login_attempts = 0
        user.locked_until = None
        self.session.commit()
        self._audit(
            actor.id, "admin.account_status_changed", f"user_id={user.id} {previous}->{status}"
        )

    def unlock(self, actor, user_id):
        require_admin(actor, self.session)
        user = self._target(user_id)
        user.failed_login_attempts = 0
        user.locked_until = None
        self.session.commit()
        self._audit(actor.id, "admin.account_unlocked", f"user_id={user.id}")

    def _target(self, user_id):
        user = self.session.get(User, user_id)
        if user is None:
            raise ValueError("User does not exist")
        return user

    def _require_another_admin(self, excluded_id):
        count = (
            self.session.scalar(
                select(func.count())
                .select_from(User)
                .where(
                    User.id != excluded_id,
                    User.role == "admin",
                    User.account_status == "active",
                )
            )
            or 0
        )
        if count == 0:
            raise ValueError("The last active administrator cannot be disabled or demoted")

    def _audit(self, user_id, action, details):
        self.session.add(AuditLog(user_id=user_id, action=action, details=details[:1000]))
        self.session.commit()
