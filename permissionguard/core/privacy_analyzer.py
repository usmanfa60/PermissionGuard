SENSITIVE = {
    "android.permission.CAMERA": ("Camera", "Potential access to image or video capture."),
    "android.permission.RECORD_AUDIO": ("Microphone", "Potential access to audio capture."),
    "android.permission.ACCESS_FINE_LOCATION": (
        "Precise location",
        "Potential access to precise device location.",
    ),
    "android.permission.ACCESS_COARSE_LOCATION": (
        "Approximate location",
        "Potential access to approximate device location.",
    ),
    "android.permission.ACCESS_BACKGROUND_LOCATION": (
        "Background location",
        "Potential location access while not in the foreground.",
    ),
    "android.permission.READ_CONTACTS": ("Contacts", "Potential access to contacts data."),
    "android.permission.READ_SMS": ("Text messages", "Potential access to SMS content."),
    "android.permission.READ_CALL_LOG": ("Call history", "Potential access to call log data."),
    "android.permission.READ_PHONE_STATE": (
        "Phone state",
        "Potential access to device or subscription state.",
    ),
    "android.permission.MANAGE_EXTERNAL_STORAGE": (
        "Shared storage",
        "Broad access to shared storage on supported Android versions.",
    ),
    "android.permission.QUERY_ALL_PACKAGES": (
        "Installed applications",
        "Potential visibility into installed package names.",
    ),
    "android.permission.BLUETOOTH_SCAN": (
        "Nearby devices",
        "Potential nearby Bluetooth device discovery.",
    ),
}


def analyze_privacy(permissions):
    names = set(permissions)
    items = [
        {"name": n, "category": SENSITIVE[n][0], "potential_access": SENSITIVE[n][1]}
        for n in sorted(names)
        if n in SENSITIVE
    ]
    findings = []
    pairs = [
        (
            {"android.permission.RECORD_AUDIO", "android.permission.INTERNET"},
            "PRIV-MIC-NET",
            "Microphone and network access",
            "The combination could allow recorded audio to be transmitted if the app implements that behavior.",
        ),
        (
            {
                "android.permission.ACCESS_FINE_LOCATION",
                "android.permission.ACCESS_BACKGROUND_LOCATION",
            },
            "PRIV-LOC-BG",
            "Precise background location requested",
            "This combination may enable location collection when the app is not visible.",
        ),
        (
            {"android.permission.READ_CONTACTS", "android.permission.INTERNET"},
            "PRIV-CONTACT-NET",
            "Contacts and network access",
            "The combination could allow contact data to be sent over a network if implemented.",
        ),
        (
            {
                "android.permission.SYSTEM_ALERT_WINDOW",
                "android.permission.BIND_ACCESSIBILITY_SERVICE",
            },
            "PRIV-OVERLAY-A11Y",
            "Overlay and accessibility indicators",
            "These capabilities can create powerful user-interface access; inspect the service declaration and app purpose.",
        ),
    ]
    for required, rid, title, why in pairs:
        if required <= names:
            findings.append(
                {
                    "rule_id": rid,
                    "title": title,
                    "severity": "Medium",
                    "category": "Privacy",
                    "evidence": ", ".join(sorted(required)),
                    "explanation": why,
                    "recommendation": "Confirm the access is necessary, disclosed, and limited to the intended user-facing feature.",
                    "confidence": "low",
                    "score_category": "privacy",
                }
            )
    return items, findings
