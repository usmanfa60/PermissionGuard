"""Build the offline Android permission index from named platform permission constants."""

import json
from pathlib import Path

GROUPS = {
    "Camera and microphone": "CAMERA RECORD_AUDIO CAPTURE_AUDIO_OUTPUT",
    "Location": "ACCESS_FINE_LOCATION ACCESS_COARSE_LOCATION ACCESS_BACKGROUND_LOCATION ACCESS_LOCATION_EXTRA_COMMANDS ACCESS_MOCK_LOCATION",
    "Contacts and calendar": "READ_CONTACTS WRITE_CONTACTS GET_ACCOUNTS READ_CALENDAR WRITE_CALENDAR",
    "Messaging and calls": "READ_SMS SEND_SMS RECEIVE_SMS RECEIVE_MMS RECEIVE_WAP_PUSH READ_CALL_LOG WRITE_CALL_LOG PROCESS_OUTGOING_CALLS READ_PHONE_STATE READ_PHONE_NUMBERS READ_BASIC_PHONE_STATE CALL_PHONE ANSWER_PHONE_CALLS ADD_VOICEMAIL USE_SIP",
    "Storage and media": "READ_EXTERNAL_STORAGE WRITE_EXTERNAL_STORAGE MANAGE_EXTERNAL_STORAGE READ_MEDIA_IMAGES READ_MEDIA_VIDEO READ_MEDIA_AUDIO READ_MEDIA_VISUAL_USER_SELECTED ACCESS_MEDIA_LOCATION",
    "Network and connectivity": "INTERNET ACCESS_NETWORK_STATE ACCESS_WIFI_STATE CHANGE_WIFI_STATE CHANGE_NETWORK_STATE BLUETOOTH BLUETOOTH_ADMIN BLUETOOTH_CONNECT BLUETOOTH_SCAN BLUETOOTH_ADVERTISE NEARBY_WIFI_DEVICES NFC",
    "Notifications and sensors": "POST_NOTIFICATIONS ACCESS_NOTIFICATION_POLICY VIBRATE BODY_SENSORS BODY_SENSORS_BACKGROUND ACTIVITY_RECOGNITION SCHEDULE_EXACT_ALARM USE_EXACT_ALARM USE_BIOMETRIC USE_FINGERPRINT",
    "Applications and device access": "QUERY_ALL_PACKAGES REQUEST_INSTALL_PACKAGES REQUEST_DELETE_PACKAGES SYSTEM_ALERT_WINDOW PACKAGE_USAGE_STATS GET_TASKS KILL_BACKGROUND_PROCESSES REORDER_TASKS",
    "Boot and background": "RECEIVE_BOOT_COMPLETED WAKE_LOCK FOREGROUND_SERVICE FOREGROUND_SERVICE_CAMERA FOREGROUND_SERVICE_MICROPHONE FOREGROUND_SERVICE_LOCATION FOREGROUND_SERVICE_DATA_SYNC RECEIVE_USER_PRESENT",
    "Accounts and authentication": "AUTHENTICATE_ACCOUNTS MANAGE_ACCOUNTS USE_CREDENTIALS GET_ACCOUNTS_PRIVILEGED",
    "System and administration": "CHANGE_CONFIGURATION SET_TIME SET_TIME_ZONE WRITE_SETTINGS WRITE_SECURE_SETTINGS DUMP",
    "Accessibility and input": "BIND_ACCESSIBILITY_SERVICE BIND_INPUT_METHOD BIND_NOTIFICATION_LISTENER_SERVICE BIND_DEVICE_ADMIN BIND_VPN_SERVICE BIND_WALLPAPER BIND_APPWIDGET BIND_AUTOFILL_SERVICE BIND_CHOOSER_TARGET_SERVICE BIND_JOB_SERVICE BIND_PRINT_SERVICE BIND_QUICK_SETTINGS_TILE BIND_NFC_SERVICE BIND_REMOTEVIEWS BIND_TEXT_SERVICE BIND_VOICE_INTERACTION BIND_VR_LISTENER_SERVICE",
    "Other platform access": "FLASHLIGHT READ_SYNC_SETTINGS WRITE_SYNC_SETTINGS READ_SYNC_STATS SET_WALLPAPER MANAGE_OWN_CALLS REQUEST_IGNORE_BATTERY_OPTIMIZATIONS REQUEST_COMPANION_RUN_IN_BACKGROUND GET_PACKAGE_SIZE PERSISTENT_ACTIVITY EXPAND_STATUS_BAR",
    "Additional platform access": "REQUEST_PASSWORD_COMPLEXITY BIND_CALL_REDIRECTION_SERVICE BIND_CARRIER_MESSAGING_CLIENT_SERVICE BIND_CARRIER_MESSAGING_SERVICE BIND_CHOOSER_TARGET_SERVICE BIND_CONTROLS BIND_INCALL_SERVICE BIND_MIDI_DEVICE_SERVICE BIND_QUICK_ACCESS_WALLET_SERVICE BIND_SCREENING_SERVICE BIND_TELECOM_CONNECTION_SERVICE",
}

rows = []
seen = set()
for category, names in GROUPS.items():
    for token in names.split():
        namespace = (
            "com.android.alarm.permission."
            if token == "SET_ALARM"
            else "com.android.launcher.permission."
            if token in {"INSTALL_SHORTCUT", "UNINSTALL_SHORTCUT"}
            else "android.permission."
        )
        name = namespace + token
        if name in seen:
            continue
        seen.add(name)
        title = token.replace("_", " ").title()
        rows.append(
            {
                "name": name,
                "title": title,
                "category": category,
                "protection_level": "Varies by permission and Android version; consult the linked Android reference",
                "description": f"Android platform permission associated with {category.lower()}. Static declaration alone does not establish that access was granted or used.",
                "risk": "Context dependent",
                "recommendation": "Check necessity, runtime grant status, Android version behavior, and the app feature that uses it.",
                "reference": "https://developer.android.com/reference/android/Manifest.permission",
            }
        )
Path(__file__).resolve().parents[1].joinpath("data").mkdir(exist_ok=True)
content = json.dumps(rows, indent=2, ensure_ascii=False) + "\n"
for destination in (
    Path(__file__).resolve().parents[1] / "data" / "permission_catalog.json",
    Path(__file__).resolve().parents[1] / "permissionguard" / "data" / "permission_catalog.json",
):
    destination.parent.mkdir(exist_ok=True)
    destination.write_text(content, encoding="utf-8")
source_data = Path(__file__).resolve().parents[1] / "data"
package_data = Path(__file__).resolve().parents[1] / "permissionguard" / "data"
for source in source_data.glob("*.json"):
    if source.name != "permission_catalog.json":
        (package_data / source.name).write_text(
            source.read_text(encoding="utf-8"), encoding="utf-8"
        )
