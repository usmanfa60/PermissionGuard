import re
import json
import zipfile
from pathlib import Path

URL = re.compile(rb"https?://[^\x00\s\"'<>]{1,180}", re.IGNORECASE)
TRACKER_DATA = Path(__file__).resolve().parents[1] / "data" / "tracker_signatures.json"
if not TRACKER_DATA.exists():
    TRACKER_DATA = Path(__file__).resolve().parents[2] / "data" / "tracker_signatures.json"


def inspect_static_indicators(archive, max_bytes=32 * 1024 * 1024):
    findings, consumed = [], 0
    http_count, dex_count, native_count = 0, 0, 0
    dex_data_parts = []
    for item in archive.infolist():
        name = item.filename
        low = name.lower()
        if low.endswith(".dex"):
            dex_count += 1
        if low.endswith((".so", ".elf")):
            native_count += 1
        if item.file_size > 32 * 1024 * 1024 or consumed + item.file_size > max_bytes:
            continue
        if not low.endswith((".dex", ".xml", ".json", ".txt", ".properties")):
            continue
        try:
            data = archive.read(item)
        except (zipfile.BadZipFile, KeyError, OSError, RuntimeError):
            data = b""
        if not data:
            continue
        consumed += len(data)
        if low.endswith(".dex"):
            dex_data_parts.append(data)
        http_count += sum(1 for u in URL.findall(data) if u.lower().startswith(b"http://"))
    if http_count:
        findings.append(
            {
                "rule_id": "IND-HTTP",
                "title": "Unencrypted HTTP URL strings found",
                "severity": "Low",
                "category": "Static indicator",
                "evidence": f"At least {http_count} HTTP URL string(s) within scanned text-like entries",
                "explanation": "String presence does not prove that a URL is used or that sensitive data is transmitted.",
                "recommendation": "Review call sites and prefer HTTPS for sensitive communication.",
                "confidence": "low",
                "score_category": "indicator",
            }
        )
    matches = []
    try:
        signatures = json.loads(TRACKER_DATA.read_text(encoding="utf-8")).get("signatures", [])
    except (OSError, json.JSONDecodeError):
        signatures = []
    all_strings = b" ".join(dex_data_parts)
    for signature in signatures:
        prefix = signature.get("package_prefix", "").encode("ascii", errors="ignore")
        if prefix and prefix.lower() in all_strings.lower():
            matches.append(signature)
    for item in matches:
        findings.append(
            {
                "rule_id": "TRACKER-" + item["id"].upper(),
                "title": "Possible analytics or attribution SDK: " + item["id"],
                "severity": "Info",
                "category": "Static indicator",
                "evidence": "DEX string contains package prefix " + item["package_prefix"],
                "explanation": "The package prefix is associated with an attribution or analytics SDK. A match does not prove that tracking occurred.",
                "recommendation": "Review the app's disclosures and SDK initialization. Confirm whether the library is required and what data it transmits.",
                "confidence": "low",
                "score_category": "indicator",
            }
        )
    indicator_patterns = [
        (
            b"dalvik/system/DexClassLoader",
            "IND-DYNAMIC-LOAD",
            "Dynamic code loading reference",
            "Review the source and integrity of code loaded at runtime.",
        ),
        (
            b"java/lang/reflect/Method;",
            "IND-REFLECTION",
            "Reflection API reference",
            "Reflection is common in frameworks; verify whether sensitive operations are hidden behind it.",
        ),
        (
            b"java/lang/Runtime;->exec",
            "IND-RUNTIME-EXEC",
            "Process execution API reference",
            "Inspect call sites and arguments; the string alone does not show the method is invoked.",
        ),
        (
            b"java/lang/ProcessBuilder;",
            "IND-PROCESS-BUILDER",
            "ProcessBuilder API reference",
            "Inspect call sites; process creation can be legitimate but deserves context.",
        ),
    ]
    lowered_dex = all_strings.lower()
    for pattern, rule_id, title, recommendation in indicator_patterns:
        if pattern.lower() in lowered_dex:
            findings.append(
                {
                    "rule_id": rule_id,
                    "title": title,
                    "severity": "Info",
                    "category": "Static indicator",
                    "evidence": pattern.decode("ascii"),
                    "explanation": "A bounded DEX string scan found a sensitive API reference. This does not establish that a call site exists or that the API is used at runtime.",
                    "recommendation": recommendation,
                    "confidence": "low",
                    "score_category": "indicator",
                }
            )
    return {
        "dex_files": dex_count,
        "native_libraries": native_count,
        "bytes_scanned": consumed,
    }, findings
