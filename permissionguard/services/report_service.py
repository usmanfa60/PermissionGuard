import csv
import json
from pathlib import Path


def _safe_csv(value):
    value = str(value or "")
    return "'" + value if value.lstrip().startswith(("=", "+", "-", "@", "\t", "\r")) else value


def scan_dict(scan):
    app = scan.application
    return {
        "product": "PermissionGuard",
        "scan_id": scan.id,
        "date": scan.completed_at.isoformat() if scan.completed_at else scan.started_at.isoformat(),
        "application": {
            "name": app.app_name,
            "package": app.package_name,
            "version": app.version_name,
            "version_code": app.version_code,
            "min_sdk": app.min_sdk,
            "target_sdk": app.target_sdk,
            "size_bytes": app.file_size,
            "sha256": app.sha256,
            "sha512": app.sha512,
        },
        "risk": {
            "score": scan.risk_score,
            "level": scan.risk_level,
            "scoring_version": scan.scoring_version,
        },
        "status": scan.scan_status,
        "confidence": scan.confidence,
        "permissions": [p.observed_permission_name for p in scan.permissions],
        "findings": [
            {
                "rule_id": f.rule_id,
                "title": f.title,
                "severity": f.severity,
                "category": f.category,
                "evidence": f.evidence,
                "explanation": f.explanation,
                "recommendation": f.recommendation,
                "confidence": f.confidence,
            }
            for f in scan.findings
        ],
        "components": [
            {
                "name": c.component_name,
                "type": c.component_type,
                "exported": c.exported,
                "permission": c.required_permission,
            }
            for c in scan.components
        ],
        "signing_schemes": sorted(
            {scheme for cert in scan.certificates for scheme in cert.schemes.split(",") if scheme}
        ),
        "certificates": [
            {
                "subject": cert.subject,
                "issuer": cert.issuer,
                "serial_number": cert.serial_number,
                "fingerprint_sha256": cert.fingerprint_sha256,
                "valid_from": cert.valid_from,
                "valid_until": cert.valid_until,
                "signature_algorithm": cert.signature_algorithm,
                "public_key_algorithm": cert.public_key_algorithm,
                "public_key_size": cert.public_key_size,
                "schemes": cert.schemes,
            }
            for cert in scan.certificates
        ],
        "manifest_xml": scan.manifest_text,
        "limitations": "Static analysis cannot establish runtime behavior or guarantee APK safety.",
    }


def export_json(scan, path):
    Path(path).write_text(
        json.dumps(scan_dict(scan), indent=2, ensure_ascii=False), encoding="utf-8"
    )


def export_csv(scan, path):
    data = scan_dict(scan)
    with Path(path).open("w", newline="", encoding="utf-8-sig") as stream:
        writer = csv.writer(stream)
        writer.writerow(["PermissionGuard static analysis report", ""])
        writer.writerow(["Scan ID", data["scan_id"]])
        writer.writerow(["App", _safe_csv(data["application"]["name"])])
        writer.writerow(["Package", _safe_csv(data["application"]["package"])])
        writer.writerow(["Version", _safe_csv(data["application"]["version"])])
        writer.writerow(["Version code", _safe_csv(data["application"]["version_code"])])
        writer.writerow(["Minimum Android SDK", _safe_csv(data["application"]["min_sdk"])])
        writer.writerow(["Target Android SDK", _safe_csv(data["application"]["target_sdk"])])
        writer.writerow(["File size (bytes)", data["application"]["size_bytes"]])
        writer.writerow(["SHA-256", data["application"]["sha256"]])
        writer.writerow(["SHA-512", data["application"]["sha512"]])
        writer.writerow(["Risk", data["risk"]["level"], data["risk"]["score"]])
        writer.writerow([])
        writer.writerow(["Permissions"])
        for permission in data["permissions"]:
            writer.writerow([_safe_csv(permission)])
        writer.writerow([])
        writer.writerow(
            ["Extracted certificate metadata (signature verification is not performed)"]
        )
        writer.writerow(
            [
                "SHA-256",
                "Serial number",
                "Subject",
                "Issuer",
                "Valid from",
                "Valid until",
                "Signature algorithm",
                "Public key",
                "Schemes",
            ]
        )
        for cert in data["certificates"]:
            writer.writerow(
                [
                    cert["fingerprint_sha256"],
                    *[
                        _safe_csv(cert[key])
                        for key in (
                            "serial_number",
                            "subject",
                            "issuer",
                            "valid_from",
                            "valid_until",
                            "signature_algorithm",
                        )
                    ],
                    _safe_csv(
                        f"{cert['public_key_algorithm']} ({cert['public_key_size'] or 'unknown'} bits)"
                    ),
                    _safe_csv(cert["schemes"]),
                ]
            )
        writer.writerow([])
        writer.writerow(
            [
                "Rule ID",
                "Title",
                "Severity",
                "Category",
                "Evidence",
                "Explanation",
                "Recommendation",
            ]
        )
        for f in data["findings"]:
            writer.writerow(
                [
                    _safe_csv(f[k])
                    for k in (
                        "rule_id",
                        "title",
                        "severity",
                        "category",
                        "evidence",
                        "explanation",
                        "recommendation",
                    )
                ]
            )


def export_pdf(scan, path):
    from html import escape

    from reportlab.lib import colors
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import (
        Paragraph,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )

    data = scan_dict(scan)
    styles = getSampleStyleSheet()
    story = [
        Paragraph("PermissionGuard | APK Static Analysis Report", styles["Title"]),
        Spacer(1, 12),
    ]
    app = data["application"]
    table = [
        ["Application", escape(app["name"])],
        ["Package", escape(app["package"])],
        ["Version", escape(app["version"])],
        ["Version code", escape(app["version_code"])],
        ["Minimum / target SDK", f"{escape(app['min_sdk'])} / {escape(app['target_sdk'])}"],
        ["File size", f"{app['size_bytes']} bytes"],
        ["Scan ID / date", f"{data['scan_id']} / {escape(data['date'])}"],
        ["SHA-256", escape(app["sha256"])],
        ["SHA-512", escape(app["sha512"])],
        ["Risk assessment", f"{data['risk']['level']} ({data['risk']['score']}/100)"],
    ]
    t = Table(table, colWidths=[120, 390])
    t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#152235")),
                ("TEXTCOLOR", (0, 0), (0, -1), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.3, colors.grey),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    story += [t, Spacer(1, 14)]
    story.append(Paragraph("Signing certificates (extracted metadata only)", styles["Heading2"]))
    story.append(
        Paragraph(
            "Detected schemes: "
            + escape(", ".join(data["signing_schemes"]) or "None reported")
            + ". Certificate extraction does not verify the APK signature.",
            styles["BodyText"],
        )
    )
    cert_rows = [["SHA-256", "Serial", "Subject", "Issuer", "Validity", "Signature", "Public key"]]
    cert_rows.extend(
        [
            escape(c["fingerprint_sha256"]),
            escape(c["serial_number"]),
            escape(c["subject"]),
            escape(c["issuer"]),
            escape(c["valid_from"] + " - " + c["valid_until"]),
            escape(c["signature_algorithm"]),
            escape(f"{c['public_key_algorithm']} ({c['public_key_size'] or 'unknown'} bits)"),
        ]
        for c in data["certificates"]
    )
    if len(cert_rows) == 1:
        cert_rows.append(["No certificates extracted", "", "", "", "", "", ""])
    cert_table = Table(cert_rows, repeatRows=1, colWidths=[80, 48, 95, 90, 93, 55, 59])
    cert_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0B1220")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.3, colors.grey),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("FONTSIZE", (0, 0), (-1, -1), 7),
            ]
        )
    )
    story.extend([cert_table, Spacer(1, 12)])
    story.append(Paragraph("Executive summary", styles["Heading2"]))
    story.append(
        Paragraph(
            "This report records statically observed APK metadata. A permission declaration does not show that access was granted or used. This heuristic is not a malware verdict or safety guarantee.",
            styles["BodyText"],
        )
    )
    story.append(Paragraph("Declared permissions", styles["Heading2"]))
    for name in data["permissions"]:
        story.append(Paragraph(escape(name), styles["BodyText"]))
    story.append(Paragraph("Security and privacy findings", styles["Heading2"]))
    rows = [["Severity", "Rule / title", "Evidence", "Recommendation"]]
    rows += [
        [
            escape(f["severity"]),
            escape(f["rule_id"] + " — " + f["title"]),
            escape(f["evidence"]),
            escape(f["recommendation"]),
        ]
        for f in data["findings"]
    ]
    if len(rows) == 1:
        rows.append(["—", "No rules triggered", "—", "—"])
    tbl = Table(rows, repeatRows=1, colWidths=[55, 130, 145, 180])
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0B1220")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.3, colors.grey),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("FONTSIZE", (0, 0), (-1, -1), 7),
            ]
        )
    )
    story.append(tbl)
    story.append(Spacer(1, 12))
    story.append(Paragraph("Limitations", styles["Heading2"]))
    story.append(
        Paragraph(
            escape(data["limitations"])
            + " Androguard extraction does not by itself verify APK signature integrity. Static string checks are bounded and may miss indicators.",
            styles["BodyText"],
        )
    )

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.drawString(40, 24, "PermissionGuard • Offline static analysis")
        canvas.drawRightString(letter[0] - 40, 24, f"Page {doc.page}")
        canvas.restoreState()

    SimpleDocTemplate(
        str(path), pagesize=letter, rightMargin=40, leftMargin=40, topMargin=42, bottomMargin=42
    ).build(story, onFirstPage=footer, onLaterPages=footer)
