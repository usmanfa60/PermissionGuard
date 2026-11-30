from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, VerifyMismatchError

_hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)


def hash_password(password: str) -> str:
    if not isinstance(password, str):
        raise ValueError("Password must be text")
    if len(password) < 12:
        raise ValueError("Password must contain at least 12 characters")
    if len(password) > 256:
        raise ValueError("Password cannot exceed 256 characters")
    return _hasher.hash(password)


def verify_password(encoded: str, password: str) -> bool:
    if not isinstance(password, str) or len(password) > 256:
        return False
    try:
        return _hasher.verify(encoded, password)
    except (VerifyMismatchError, VerificationError, TypeError):
        return False
