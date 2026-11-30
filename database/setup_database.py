from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from permissionguard.database.connection import create_empty_db

if __name__ == "__main__":
    target = Path(__file__).resolve().parent / "permissionguard_empty.sqlite3"
    create_empty_db(target)
    print(f"Initialized empty schema: {target}")
