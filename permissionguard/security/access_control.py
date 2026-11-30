class AuthorizationError(PermissionError):
    pass


def require_admin(user, session=None):
    if session is not None and user is not None:
        user = session.get(type(user), user.id)
    if user is None or user.role != "admin" or user.account_status != "active":
        raise AuthorizationError("Administrator access is required")
