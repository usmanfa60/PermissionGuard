import json
from pathlib import Path

_DATA = Path(__file__).resolve().parents[1] / "data" / "permission_catalog.json"
if not _DATA.exists():
    _DATA = Path(__file__).resolve().parents[2] / "data" / "permission_catalog.json"
CATALOG = {x["name"]: x for x in json.loads(_DATA.read_text(encoding="utf-8"))}


def describe_permission(name: str) -> dict:
    result = CATALOG.get(name)
    if result:
        return {**result, "declared": True, "granted": "Not knowable from a static APK scan"}
    return {
        "name": name,
        "title": name.rsplit(".", 1)[-1].replace("_", " ").title(),
        "category": "Unknown or custom",
        "protection_level": "Unknown",
        "description": "No verified catalog entry is available for this permission.",
        "risk": "Unknown",
        "recommendation": "Review the defining package and Android documentation.",
        "declared": True,
        "granted": "Not knowable from a static APK scan",
    }
