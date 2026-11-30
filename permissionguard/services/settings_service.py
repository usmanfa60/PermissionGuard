import json

from sqlalchemy import delete, select

from permissionguard.database.models import Setting

DEFAULTS = {
    "theme": "dark",
    "max_apk_mb": 512,
    "scan_timeout_seconds": 180,
    "session_timeout_minutes": 30,
    "remember_manifest": True,
    "default_export_dir": "",
}


class SettingsService:
    def __init__(self, session):
        self.session = session

    def get_all(self, user_id=None):
        result = dict(DEFAULTS)
        for row in self.session.scalars(select(Setting).where(Setting.user_id == user_id)):
            try:
                result[row.setting_key] = json.loads(row.setting_value)
            except json.JSONDecodeError:
                continue
        return result

    def set(self, key, value, user_id=None):
        if key not in DEFAULTS:
            raise ValueError("Unsupported setting")
        row = self.session.scalar(
            select(Setting).where(Setting.user_id == user_id, Setting.setting_key == key)
        )
        if row is None:
            row = Setting(user_id=user_id, setting_key=key, setting_value=json.dumps(value))
            self.session.add(row)
        else:
            row.setting_value = json.dumps(value)
        self.session.commit()

    def reset(self, user_id=None):
        self.session.execute(delete(Setting).where(Setting.user_id == user_id))
        self.session.commit()
        return self.get_all(user_id)
