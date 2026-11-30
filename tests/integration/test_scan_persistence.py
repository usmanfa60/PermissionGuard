from permissionguard.database.models import Application, Finding, Scan, ScanPermission
from permissionguard.services.report_service import scan_dict
from permissionguard.services.scan_service import ScanService


def test_persisted_scan_can_be_reloaded_and_exported(session):
    app = Application(app_name="Sample", package_name="org.example", sha256="a" * 64)
    scan = Scan(
        application=app,
        risk_score=26,
        risk_level="Moderate",
        scan_status="completed",
        confidence="partial",
    )
    scan.permissions = [ScanPermission(observed_permission_name="android.permission.CAMERA")]
    scan.findings = [
        Finding(rule_id="T-1", title="Test", severity="Low", category="test", evidence="manifest")
    ]
    session.add(scan)
    session.commit()
    loaded = ScanService(session).get_scan(scan.id)
    data = scan_dict(loaded)
    assert data["application"]["package"] == "org.example"
    assert data["permissions"] == ["android.permission.CAMERA"]
    assert data["findings"][0]["rule_id"] == "T-1"


def test_comparison_reports_permission_deltas():
    from permissionguard.core.comparison_engine import compare_scans

    left = Scan(
        application=Application(app_name="A", package_name="org.a", sha256="b" * 64),
        risk_score=1,
        permissions=[ScanPermission(observed_permission_name="android.permission.INTERNET")],
        findings=[],
        components=[],
    )
    right = Scan(
        application=Application(app_name="A", package_name="org.a", sha256="c" * 64),
        risk_score=2,
        permissions=[ScanPermission(observed_permission_name="android.permission.CAMERA")],
        findings=[],
        components=[],
    )
    value = compare_scans(left, right)
    assert value["same_package"]
    assert value["permissions_added"] == ["android.permission.CAMERA"]
    assert value["permissions_removed"] == ["android.permission.INTERNET"]


def test_scan_service_persists_actual_analysis_payload(session, monkeypatch, tmp_path):
    import permissionguard.services.scan_service as module

    payload = {
        "app_name": "Fixture",
        "package_name": "org.fixture",
        "version_name": "1.0",
        "version_code": "1",
        "min_sdk": "23",
        "target_sdk": "35",
        "file_size": 10,
        "hashes": {"sha256": "d" * 64, "sha512": "e" * 128},
        "risk": {"score": 4, "level": "Low", "scoring_version": "1.0"},
        "analysis_confidence": "partial static analysis",
        "manifest_text": "<manifest />",
        "permissions": ["android.permission.INTERNET"],
        "findings": [],
        "components": [],
        "signing_schemes": ["v2"],
        "certificates": [
            {
                "subject": "CN=Example",
                "issuer": "CN=Example",
                "serial_number": "01",
                "fingerprint_sha256": "f" * 64,
                "valid_from": "2026-01-01T00:00:00",
                "valid_until": "2030-01-01T00:00:00",
                "signature_algorithm": "sha256",
                "public_key_algorithm": "_RSAPublicKey",
                "public_key_size": 2048,
            }
        ],
    }
    monkeypatch.setattr(module, "analyze_apk", lambda *args, **kwargs: dict(payload))
    result = ScanService(session).scan(tmp_path / "benign.apk")
    assert result["scan_id"]
    saved = ScanService(session).get_scan(result["scan_id"])
    assert saved.application.package_name == "org.fixture"
    assert saved.permissions[0].observed_permission_name == "android.permission.INTERNET"
    data = scan_dict(saved)
    assert data["signing_schemes"] == ["v2"]
    assert data["certificates"][0]["fingerprint_sha256"] == "f" * 64
