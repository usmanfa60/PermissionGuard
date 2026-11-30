from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import selectinload

from permissionguard.core.apk_analyzer import analyze_apk
from permissionguard.database.models import (
    Application,
    AuditLog,
    Certificate,
    Component,
    Finding,
    Scan,
    ScanPermission,
)


class ScanService:
    def __init__(self, session):
        self.session = session

    def scan(
        self,
        path,
        user_id=None,
        max_apk_bytes=None,
        timeout_seconds=None,
        remember_manifest=True,
        cancel_event=None,
    ):
        result = analyze_apk(
            path,
            max_apk_bytes=max_apk_bytes,
            timeout_seconds=timeout_seconds,
            cancel_event=cancel_event,
        )
        app = self.session.scalar(
            select(Application).where(Application.sha256 == result["hashes"]["sha256"])
        )
        if app is None:
            app = Application(
                app_name=result.get("app_name") or "Unknown application",
                package_name=result.get("package_name") or "",
                version_name=result.get("version_name") or "",
                version_code=str(result.get("version_code") or ""),
                min_sdk=str(result.get("min_sdk") or ""),
                target_sdk=str(result.get("target_sdk") or ""),
                file_size=result["file_size"],
                sha256=result["hashes"]["sha256"],
                sha512=result["hashes"]["sha512"],
            )
            self.session.add(app)
            self.session.flush()
        scan = Scan(
            application_id=app.id,
            user_id=user_id,
            risk_score=result["risk"]["score"],
            risk_level=result["risk"]["level"],
            confidence=result["analysis_confidence"],
            scan_status="completed",
            scoring_version=result["risk"]["scoring_version"],
            completed_at=datetime.now(UTC),
            manifest_text=result.get("manifest_text", "") if remember_manifest else "",
        )
        scan.findings = [
            Finding(
                rule_id=f["rule_id"],
                title=f["title"],
                severity=f["severity"],
                category=f.get("category", ""),
                evidence=f.get("evidence", ""),
                explanation=f.get("explanation", ""),
                recommendation=f.get("recommendation", ""),
                confidence=f.get("confidence", "medium"),
            )
            for f in result["findings"]
        ]
        scan.permissions = [
            ScanPermission(observed_permission_name=p) for p in result.get("permissions", [])
        ]
        scan.components = [
            Component(
                component_name=c.get("name", "unknown"),
                component_type=c.get("type", "unknown"),
                exported=bool(c.get("exported")),
                required_permission=c.get("permission", ""),
            )
            for c in result.get("components", [])
        ]
        schemes = ",".join(result.get("signing_schemes", []))
        scan.certificates = [
            Certificate(
                subject=cert.get("subject", ""),
                issuer=cert.get("issuer", ""),
                serial_number=cert.get("serial_number", ""),
                fingerprint_sha256=cert["fingerprint_sha256"],
                valid_from=cert.get("valid_from", ""),
                valid_until=cert.get("valid_until", ""),
                signature_algorithm=cert.get("signature_algorithm", ""),
                public_key_algorithm=cert.get("public_key_algorithm", ""),
                public_key_size=cert.get("public_key_size"),
                schemes=schemes,
            )
            for cert in result.get("certificates", [])
            if cert.get("fingerprint_sha256")
        ]
        self.session.add(scan)
        self.session.flush()
        self.session.add(
            AuditLog(
                user_id=user_id,
                action="scan.completed",
                details=f"scan_id={scan.id} package={app.package_name[:200]}",
            )
        )
        self.session.commit()
        result["scan_id"] = scan.id
        return result

    def list_scans(self, query="", limit=500):
        stmt = (
            select(Scan)
            .options(selectinload(Scan.application))
            .join(Application)
            .order_by(Scan.started_at.desc())
            .limit(limit)
        )
        if query:
            like = f"%{query}%"
            stmt = stmt.where(
                (Application.app_name.like(like))
                | (Application.package_name.like(like))
                | (Application.sha256.like(like))
            )
        return list(self.session.scalars(stmt).unique())

    def get_scan(self, scan_id):
        stmt = (
            select(Scan)
            .options(
                selectinload(Scan.application),
                selectinload(Scan.findings),
                selectinload(Scan.permissions),
                selectinload(Scan.components),
                selectinload(Scan.certificates),
            )
            .where(Scan.id == scan_id)
        )
        return self.session.scalar(stmt)

    def delete_scan(self, scan_id, user_id=None):
        scan = self.session.get(Scan, scan_id)
        if scan:
            app = scan.application
            self.session.add(
                AuditLog(
                    user_id=user_id,
                    action="scan.deleted",
                    details=f"scan_id={scan_id}",
                )
            )
            self.session.delete(scan)
            self.session.flush()
            if not app.scans:
                self.session.delete(app)
            self.session.commit()
