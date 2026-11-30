from pathlib import Path

from platformdirs import user_data_path

APP_NAME = "PermissionGuard"
APP_VERSION = "0.1.0"
DATA_DIR = Path(user_data_path(APP_NAME, "PermissionGuard"))
DATABASE_PATH = DATA_DIR / "permissionguard.sqlite3"
MAX_APK_BYTES = 512 * 1024 * 1024
MAX_ARCHIVE_ENTRIES = 20_000
MAX_MANIFEST_BYTES = 8 * 1024 * 1024
MAX_TOTAL_UNCOMPRESSED = 2 * 1024 * 1024 * 1024
MAX_COMPRESSION_RATIO = 200
SCAN_TIMEOUT_SECONDS = 180
SCORING_VERSION = "1.0"
