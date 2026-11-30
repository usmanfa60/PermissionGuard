def analyze_manifest(metadata: dict) -> list[dict]:
    findings = []
    manifest = metadata.get("manifest", {})
    target = _int_or_none(metadata.get("target_sdk"))
    if manifest.get("debuggable") is True:
        findings.append(
            _finding(
                "CFG-DEBUG",
                "Application is debuggable",
                "High",
                "Configuration",
                "android:debuggable=true",
                "Debug builds can expose debugging interfaces and sensitive state.",
                "Ship production builds with debuggable disabled.",
            )
        )
    if manifest.get("uses_cleartext_traffic") is True:
        findings.append(
            _finding(
                "CFG-CLEARTEXT",
                "Cleartext traffic is permitted",
                "Medium",
                "Configuration",
                "android:usesCleartextTraffic=true",
                "Network traffic may be sent without transport encryption.",
                "Disable cleartext traffic and use a reviewed network security configuration.",
            )
        )
    if manifest.get("allow_backup") is True:
        findings.append(
            _finding(
                "CFG-BACKUP",
                "Application backup is enabled",
                "Info",
                "Configuration",
                "android:allowBackup=true",
                "Backup behavior can expose app data depending on OS version and device policy.",
                "Review which data is eligible for backup; this setting alone is not a vulnerability.",
            )
        )
    if target is not None and target < 28:
        findings.append(
            _finding(
                "CFG-OLD-TARGET",
                "Application targets an older Android API",
                "Medium",
                "Configuration",
                f"targetSdkVersion={target}",
                "Older target SDKs may retain compatibility behavior that weakens platform protections.",
                "Update target SDK and validate behavior against current Android requirements.",
            )
        )
    for component in metadata.get("components", []):
        if component.get("exported") and not component.get("permission"):
            kind = component.get("type", "component")
            sev = "Medium" if kind == "provider" else "Info"
            findings.append(
                _finding(
                    "CMP-EXPORTED-" + kind.upper(),
                    f"Exported {kind} has no declared permission",
                    sev,
                    "Configuration",
                    component.get("name", "unknown component"),
                    "Other applications may be able to interact with this exported component; exposure depends on its implementation and intent filters.",
                    "Restrict exported components or require an appropriate permission when external access is unnecessary.",
                    component=component.get("name", ""),
                )
            )
    return findings


def _int_or_none(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _finding(
    rule_id, title, severity, category, evidence, explanation, recommendation, component=""
):
    return {
        "rule_id": rule_id,
        "title": title,
        "severity": severity,
        "category": category,
        "evidence": evidence,
        "explanation": explanation,
        "recommendation": recommendation,
        "component": component,
        "confidence": "medium",
        "score_category": "configuration",
    }
