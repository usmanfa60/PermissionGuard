import zipfile

from permissionguard.core.file_validator import APKValidationError, validate_apk
from permissionguard.core.integrity_checker import hash_file
from permissionguard.core.risk_engine import score_findings


def test_stream_hashes_match_known_values(tmp_path):
    p = tmp_path / "bytes.bin"
    p.write_bytes(b"abc")
    values = hash_file(p, chunk_size=1)
    assert values["sha256"] == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert len(values["sha512"]) == 128 and len(values["md5"]) == 32


def test_score_boundaries_and_deduplication():
    assert score_findings([])["level"] == "Low"
    findings = [
        {"rule_id": str(i), "category": "configuration", "severity": "critical"} for i in range(12)
    ]
    findings.append(findings[0])
    result = score_findings(findings)
    assert result["score"] <= 100 and result["category_scores"]["configuration"] == 25
    assert result["level"] == "Moderate"  # Configuration category is capped at 25.


def _zip(path, entries):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)


def test_valid_zip_manifest_is_accepted(tmp_path):
    p = tmp_path / "benign.apk"
    _zip(p, [("AndroidManifest.xml", b"synthetic fixture")])
    assert validate_apk(p)["entries"] == 1


def test_non_zip_and_fake_extension_are_rejected(tmp_path):
    p = tmp_path / "fake.apk"
    p.write_text("not a zip")
    try:
        validate_apk(p)
    except APKValidationError:
        pass
    else:
        raise AssertionError("invalid file accepted")
    q = tmp_path / "renamed.bin"
    _zip(q, [("AndroidManifest.xml", b"x")])
    try:
        validate_apk(q)
    except APKValidationError:
        pass
    else:
        raise AssertionError("fake extension accepted")


def test_path_traversal_rejected(tmp_path):
    p = tmp_path / "traversal.apk"
    _zip(p, [("AndroidManifest.xml", b"x"), ("../outside", b"x")])
    try:
        validate_apk(p)
    except APKValidationError as exc:
        assert "unsafe path" in str(exc)
    else:
        raise AssertionError("traversal path accepted")


def test_compression_ratio_rejected(tmp_path):
    p = tmp_path / "ratio.apk"
    _zip(p, [("AndroidManifest.xml", b"0" * 100000)])
    try:
        validate_apk(p)
    except APKValidationError as exc:
        assert "compression ratio" in str(exc)
    else:
        raise AssertionError("high compression ratio accepted")
