def compare_scans(left, right):
    a, b = left.application, right.application
    pa = {p.observed_permission_name for p in left.permissions}
    pb = {p.observed_permission_name for p in right.permissions}
    fa = {f.rule_id for f in left.findings}
    fb = {f.rule_id for f in right.findings}
    ca = {c.component_name for c in left.components if c.exported}
    cb = {c.component_name for c in right.components if c.exported}
    cert_a = {c.fingerprint_sha256 for c in left.certificates}
    cert_b = {c.fingerprint_sha256 for c in right.certificates}
    return {
        "same_package": a.package_name == b.package_name,
        "left": {
            "name": a.app_name,
            "package": a.package_name,
            "version": a.version_name,
            "risk": left.risk_score,
            "sha256": a.sha256,
            "target_sdk": a.target_sdk,
        },
        "right": {
            "name": b.app_name,
            "package": b.package_name,
            "version": b.version_name,
            "risk": right.risk_score,
            "sha256": b.sha256,
            "target_sdk": b.target_sdk,
        },
        "permissions_added": sorted(pb - pa),
        "permissions_removed": sorted(pa - pb),
        "findings_added": sorted(fb - fa),
        "findings_removed": sorted(fa - fb),
        "exported_added": sorted(cb - ca),
        "exported_removed": sorted(ca - cb),
        "certificate_fingerprints_added": sorted(cert_b - cert_a),
        "certificate_fingerprints_removed": sorted(cert_a - cert_b),
    }
