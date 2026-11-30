"""Child-process Android manifest parser; emits one JSON object on stdout."""

import json
import sys


def main():
    try:
        from androguard.misc import AnalyzeAPK

        apk, _, _ = AnalyzeAPK(sys.argv[1])
        permissions = sorted(set(apk.get_permissions() or []))
        tree = apk.get_android_manifest_xml()
        manifest = {}
        components = []
        if tree is not None:
            root = tree.getroot() if hasattr(tree, "getroot") else tree
            android = "http://schemas.android.com/apk/res/android"
            app = root.find("application")
            if app is not None:
                manifest = {
                    "debuggable": _bool(app.get("{%s}debuggable" % android)),
                    "allow_backup": _bool(app.get("{%s}allowBackup" % android)),
                    "uses_cleartext_traffic": _bool(app.get("{%s}usesCleartextTraffic" % android)),
                    "network_security_config": app.get("{%s}networkSecurityConfig" % android),
                }
                for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
                    for node in app.findall(tag):
                        exported = node.get("{%s}exported" % android)
                        has_filter = node.find("intent-filter") is not None
                        # Before API 31 default exported semantics depended on intent filters.
                        is_exported = _bool(exported) if exported is not None else has_filter
                        components.append(
                            {
                                "type": "provider"
                                if tag == "provider"
                                else tag.replace("activity-alias", "activity"),
                                "name": node.get("{%s}name" % android, "unknown"),
                                "exported": bool(is_exported),
                                "permission": node.get("{%s}permission" % android, ""),
                            }
                        )
        manifest_text = ""
        if tree is not None:
            from lxml import etree

            manifest_text = etree.tostring(root, encoding="unicode")
        values = {
            "app_name": _safe(apk.get_app_name()),
            "package_name": _safe(apk.get_package()),
            "version_name": _safe(apk.get_androidversion_name()),
            "version_code": _safe(apk.get_androidversion_code()),
            "min_sdk": _safe(apk.get_min_sdk_version()),
            "target_sdk": _safe(apk.get_target_sdk_version()),
            "permissions": permissions,
            "manifest": manifest,
            "manifest_text": manifest_text,
            "components": components,
            "activities": _safe(apk.get_activities() or []),
            "services": _safe(apk.get_services() or []),
            "receivers": _safe(apk.get_receivers() or []),
            "providers": _safe(apk.get_providers() or []),
            "signing_schemes": [
                scheme
                for scheme, signed in (
                    ("v1", apk.is_signed_v1()),
                    ("v2", apk.is_signed_v2()),
                    ("v3", apk.is_signed_v3()),
                    ("v3.1", apk.is_signed_v31()),
                )
                if signed
            ],
            "certificates": _certificates(apk),
        }
        print(json.dumps(values, ensure_ascii=True))
    except Exception:
        # Deliberately suppress parser internals: stdout is a machine interface.
        print(json.dumps({"error": True}))
        return 2
    return 0


def _safe(value):
    if value is None:
        return ""
    if isinstance(value, (list, tuple, set)):
        return [_safe(x) for x in value]
    return str(value)


def _bool(value):
    if value is None:
        return None
    return value.lower() in {"true", "1"}


def _certificates(apk):
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, ed448, rsa

    certificates = []
    for raw in apk.get_certificates():
        try:
            cert = x509.load_der_x509_certificate(raw.dump())
            public_key = cert.public_key()
            signature_hash = cert.signature_hash_algorithm
            signature_oid = cert.signature_algorithm_oid
            signature_name = getattr(signature_oid, "_name", None) or signature_oid.dotted_string
            if signature_hash:
                signature_name += f" with {signature_hash.name.upper()}"
            if isinstance(public_key, rsa.RSAPublicKey):
                key_algorithm = "RSA"
            elif isinstance(public_key, dsa.DSAPublicKey):
                key_algorithm = "DSA"
            elif isinstance(public_key, ec.EllipticCurvePublicKey):
                key_algorithm = "Elliptic curve"
            elif isinstance(public_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
                key_algorithm = type(public_key).__name__.removesuffix("PublicKey").upper()
            else:
                key_algorithm = type(public_key).__name__
            certificates.append(
                {
                    "subject": cert.subject.rfc4514_string(),
                    "issuer": cert.issuer.rfc4514_string(),
                    "serial_number": format(cert.serial_number, "x"),
                    "fingerprint_sha256": cert.fingerprint(hashes.SHA256()).hex(),
                    "valid_from": cert.not_valid_before.isoformat(),
                    "valid_until": cert.not_valid_after.isoformat(),
                    "signature_algorithm": signature_name,
                    "public_key_algorithm": key_algorithm,
                    "public_key_size": getattr(public_key, "key_size", None),
                }
            )
        except (ValueError, TypeError, UnsupportedAlgorithm, AttributeError):
            continue
    return certificates


if __name__ == "__main__":
    raise SystemExit(main())
