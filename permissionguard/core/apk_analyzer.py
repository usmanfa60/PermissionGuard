import json
import os
import subprocess  # nosec B404
import sys
import time
import zipfile
from pathlib import Path

from permissionguard.config import MAX_APK_BYTES, SCAN_TIMEOUT_SECONDS
from permissionguard.core.file_validator import validate_apk
from permissionguard.core.indicator_engine import inspect_static_indicators
from permissionguard.core.integrity_checker import hash_file
from permissionguard.core.manifest_analyzer import analyze_manifest
from permissionguard.core.privacy_analyzer import analyze_privacy
from permissionguard.core.risk_engine import score_findings

# The parser subprocess receives a fixed script path and an APK path as argv data; it never uses a shell.


class APKAnalysisError(RuntimeError):
    pass


class ScanCancelled(APKAnalysisError):
    pass


def _parser_command(script: Path, apk_path: Path) -> list[str]:
    if getattr(sys, "frozen", False):
        return [sys.executable, "--pg-parser", str(apk_path)]
    return [sys.executable, str(script), str(apk_path)]


def analyze_apk(
    path: str | Path, max_apk_bytes=None, timeout_seconds=None, cancel_event=None
) -> dict:
    p = Path(path).resolve()
    validate_apk(p, max_apk_bytes or MAX_APK_BYTES)
    # The binary manifest parser runs in a child interpreter so a hung parser can be terminated.
    script = Path(__file__).with_name("isolated_parser.py")
    env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
    timeout = timeout_seconds or SCAN_TIMEOUT_SECONDS
    try:
        proc = subprocess.Popen(  # nosec B603
            _parser_command(script, p),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            cwd=str(p.parent),
        )
    except OSError as exc:
        raise APKAnalysisError("Could not start the isolated Android manifest parser") from exc
    deadline = time.monotonic() + timeout
    while True:
        if cancel_event is not None and cancel_event.is_set():
            _stop_parser(proc)
            raise ScanCancelled("Scan cancelled")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            _stop_parser(proc)
            raise APKAnalysisError("Android manifest parser exceeded the time limit")
        try:
            stdout, _stderr = proc.communicate(timeout=min(0.25, remaining))
            break
        except subprocess.TimeoutExpired:
            continue
    if proc.returncode != 0:
        raise APKAnalysisError(
            "APK could not be parsed by Androguard. Check that dependencies are installed."
        )
    try:
        result = json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise APKAnalysisError("APK parser returned invalid metadata") from exc
    if result.get("error"):
        raise APKAnalysisError("APK manifest is malformed or unsupported")
    result["file_name"] = p.name
    result["file_size"] = p.stat().st_size
    result["hashes"] = hash_file(p)
    with zipfile.ZipFile(p) as archive:
        counts, static_findings = inspect_static_indicators(archive)
    result["package_inventory"] = counts
    permissions = result.get("permissions", [])
    privacy_items, privacy_findings = analyze_privacy(permissions)
    result["privacy_items"] = privacy_items
    findings = analyze_manifest(result) + privacy_findings + static_findings
    # Permission findings are disclosures, not a verdict; a deterministic capped contribution.
    high_privacy = [
        x
        for x in permissions
        if x
        in {
            "android.permission.READ_SMS",
            "android.permission.SEND_SMS",
            "android.permission.RECORD_AUDIO",
            "android.permission.ACCESS_BACKGROUND_LOCATION",
            "android.permission.MANAGE_EXTERNAL_STORAGE",
            "android.permission.READ_CALL_LOG",
            "android.permission.READ_CONTACTS",
        }
    ]
    if high_privacy:
        findings.append(
            {
                "rule_id": "PERM-SENSITIVE",
                "title": "Sensitive permissions declared",
                "severity": "Low",
                "category": "Permission exposure",
                "score_category": "permission",
                "evidence": ", ".join(high_privacy),
                "explanation": "These declarations may enable access to sensitive data when granted and used; a declaration is not evidence of use.",
                "recommendation": "Verify each permission is necessary and request runtime access only when the feature is used.",
                "confidence": "high",
            }
        )
    result["findings"] = findings
    result["risk"] = score_findings(findings)
    result["scan_status"] = "completed"
    result["analysis_confidence"] = (
        "partial: static manifest and bounded strings; no dynamic behavior analysis"
    )
    return result


def _stop_parser(proc):
    if proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.communicate(timeout=2)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
