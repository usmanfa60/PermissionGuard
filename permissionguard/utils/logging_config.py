import logging
from logging.handlers import RotatingFileHandler

from permissionguard.config import DATA_DIR


def configure_logging():
    log_dir = DATA_DIR / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    root = logging.getLogger("permissionguard")
    if root.handlers:
        return root
    root.setLevel(logging.INFO)
    handler = RotatingFileHandler(
        log_dir / "permissionguard.log", maxBytes=2_000_000, backupCount=4, encoding="utf-8"
    )
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
    root.addHandler(handler)
    return root
