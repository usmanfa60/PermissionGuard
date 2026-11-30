from datetime import UTC, datetime
from pathlib import Path
from threading import Event

from PySide6.QtCore import QEvent, Qt, QThread, QTimer, Signal
from PySide6.QtGui import QIcon, QTextDocument
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QSpinBox,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)
from sqlalchemy import func, select

from permissionguard.config import APP_VERSION, DATA_DIR
from permissionguard.core.comparison_engine import compare_scans
from permissionguard.core.integrity_checker import hash_file
from permissionguard.core.permission_analyzer import describe_permission
from permissionguard.database.connection import SessionLocal
from permissionguard.core.apk_analyzer import ScanCancelled
from permissionguard.database.models import (
    Application,
    Finding,
    Scan,
    ScanPermission,
    User,
)
from permissionguard.services.admin_service import AdminService
from permissionguard.services.auth_service import AuthService
from permissionguard.services.database_service import backup_database, restore_database
from permissionguard.services.report_service import export_csv, export_json, export_pdf
from permissionguard.services.scan_service import ScanService
from permissionguard.services.settings_service import SettingsService

NAV = [
    "Dashboard",
    "APK Scanner",
    "Permission Analyzer",
    "Privacy Analysis",
    "Security Findings",
    "Malware Indicators",
    "Certificate Inspector",
    "Manifest Viewer",
    "File Integrity",
    "Application Comparison",
    "Scan History",
    "Reports Center",
    "Security Knowledge Library",
    "Audit Logs",
    "User Management",
    "Settings",
    "About PermissionGuard",
]

STYLE = """
QWidget { background:#0B1220; color:#F8FAFC; font-family:'Segoe UI'; font-size:10pt; }
QFrame#sidebar { background:#0D1727; border-right:1px solid #26364A; }
QLabel#brand { color:#10B981; font-size:17pt; font-weight:700; padding:14px; }
QLabel#title { font-size:22pt; font-weight:650; }
QLabel#muted { color:#94A3B8; }
QPushButton { background:#152235; border:1px solid #2A3A50; border-radius:8px; padding:9px 13px; }
QPushButton:hover { border-color:#10B981; background:#1A2C40; }
QPushButton#primary { background:#059669; border:0; font-weight:600; }
QListWidget { border:0; background:transparent; outline:0; }
QListWidget::item { padding:10px 12px; border-radius:6px; margin:2px 8px; color:#CBD5E1; }
QListWidget::item:selected { background:#123B3B; color:#6EE7B7; }
QLineEdit,QComboBox,QSpinBox,QTextEdit { background:#111827; border:1px solid #334155; border-radius:6px; padding:8px; selection-background-color:#059669; }
QTableWidget { background:#111827; alternate-background-color:#152235; gridline-color:#26364A; border:1px solid #26364A; border-radius:8px; }
QHeaderView::section { background:#152235; color:#CBD5E1; padding:8px; border:0; }
QProgressBar { border:0; background:#1E293B; border-radius:5px; text-align:center; height:10px; }
QProgressBar::chunk { background:#10B981; border-radius:5px; }
"""

LIGHT_STYLE = """
QWidget { background:#F3F6FA; color:#172033; font-family:'Segoe UI'; font-size:10pt; }
QFrame#sidebar { background:#E7EDF4; border-right:1px solid #CBD5E1; }
QLabel#brand { color:#047857; font-size:17pt; font-weight:700; padding:14px; }
QLabel#title { font-size:22pt; font-weight:650; }
QLabel#muted { color:#526174; }
QPushButton { background:#E7EDF4; border:1px solid #BCC9D8; border-radius:8px; padding:9px 13px; }
QPushButton:hover { border-color:#059669; background:#DCE8E5; }
QPushButton#primary { background:#059669; color:#FFFFFF; border:0; font-weight:600; }
QListWidget { border:0; background:transparent; outline:0; }
QListWidget::item { padding:10px 12px; border-radius:6px; margin:2px 8px; color:#263447; }
QListWidget::item:selected { background:#CDEDE1; color:#065F46; }
QLineEdit,QComboBox,QSpinBox,QTextEdit { background:#FFFFFF; color:#172033; border:1px solid #BCC9D8; border-radius:6px; padding:8px; selection-background-color:#059669; }
QTableWidget { background:#FFFFFF; alternate-background-color:#EEF2F7; gridline-color:#D8E0EA; border:1px solid #D8E0EA; border-radius:8px; }
QHeaderView::section { background:#E7EDF4; color:#263447; padding:8px; border:0; }
QProgressBar { border:0; background:#E2E8F0; border-radius:5px; text-align:center; height:10px; }
QProgressBar::chunk { background:#10B981; border-radius:5px; }
"""


class ScanWorker(QThread):
    finished_batch = Signal(object)
    progress = Signal(int, int, str)

    def __init__(self, paths, user_id, settings):
        super().__init__()
        self.paths = list(paths) if isinstance(paths, (list, tuple)) else [paths]
        self.user_id, self.settings = user_id, settings
        self.cancel_event = Event()

    def cancel(self):
        self.cancel_event.set()

    def run(self):
        session = SessionLocal()
        outcomes = []
        try:
            service = ScanService(session)
            for index, path in enumerate(self.paths, start=1):
                if self.cancel_event.is_set():
                    break
                try:
                    result = service.scan(
                        path,
                        self.user_id,
                        max_apk_bytes=int(self.settings["max_apk_mb"]) * 1024 * 1024,
                        timeout_seconds=int(self.settings["scan_timeout_seconds"]),
                        remember_manifest=bool(self.settings["remember_manifest"]),
                        cancel_event=self.cancel_event,
                    )
                    outcomes.append({"path": path, "result": result})
                except ScanCancelled:
                    self.cancel_event.set()
                    break
                except Exception as exc:
                    session.rollback()
                    outcomes.append({"path": path, "error": str(exc)})
                self.progress.emit(index, len(self.paths), Path(path).name)
        except Exception as exc:
            session.rollback()
            outcomes.append({"path": "", "error": str(exc)})
        finally:
            session.close()
            self.finished_batch.emit(
                {"outcomes": outcomes, "cancelled": self.cancel_event.is_set()}
            )


class APKDropFrame(QFrame):
    files_dropped = Signal(list)

    def __init__(self):
        super().__init__()
        self.setAcceptDrops(True)

    def dragEnterEvent(self, event):
        urls = event.mimeData().urls()
        if urls and all(
            url.isLocalFile() and url.toLocalFile().lower().endswith(".apk") for url in urls
        ):
            event.acceptProposedAction()
        else:
            event.ignore()

    def dropEvent(self, event):
        paths = [url.toLocalFile() for url in event.mimeData().urls() if url.isLocalFile()]
        if paths and all(path.lower().endswith(".apk") for path in paths):
            self.files_dropped.emit(paths)
            event.acceptProposedAction()
        else:
            event.ignore()


class MainWindow(QMainWindow):
    def __init__(self, user):
        super().__init__()
        self.user = user
        self.current_scan_id = None
        self.worker = None
        self._locking = False
        self._settings = {}
        with SessionLocal() as session:
            self._settings = SettingsService(session).get_all(user.id)
        self.setWindowTitle("PermissionGuard | Android Static Analysis")
        icon = Path(__file__).resolve().parents[2] / "assets" / "icons" / "permissionguard.svg"
        if icon.exists():
            self.setWindowIcon(QIcon(str(icon)))
        self.resize(1440, 900)
        self.setMinimumSize(900, 600)
        self._apply_theme(self._settings.get("theme", "dark"))
        shell = QWidget()
        outer = QHBoxLayout(shell)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(242)
        side = QVBoxLayout(sidebar)
        side.setContentsMargins(0, 12, 0, 12)
        brand = QLabel("◈  PermissionGuard")
        brand.setObjectName("brand")
        side.addWidget(brand)
        self.nav = QListWidget()
        self.nav.addItems(NAV)
        self.nav.currentRowChanged.connect(self.render_page)
        side.addWidget(self.nav, 1)
        user_label = QLabel(f"  {user.username}  •  {user.role.title()}")
        self.user_label = user_label
        user_label.setObjectName("muted")
        side.addWidget(user_label)
        self.logout_button = QPushButton("Log out")
        self.logout_button.clicked.connect(self.close)
        side.addWidget(self.logout_button)
        outer.addWidget(sidebar)
        self.stack = QStackedWidget()
        outer.addWidget(self.stack, 1)
        self.setCentralWidget(shell)
        self.nav.setCurrentRow(0)
        self._idle_timer = QTimer(self)
        self._idle_timer.setSingleShot(True)
        self._idle_timer.timeout.connect(self._lock_session)
        QApplication.instance().installEventFilter(self)
        self._restart_idle_timer()

    def _apply_theme(self, theme):
        style = LIGHT_STYLE if theme == "light" else STYLE
        app = QApplication.instance()
        if app is not None:
            app.setStyleSheet(style)
        self.setStyleSheet(style)

    def _restart_idle_timer(self):
        if hasattr(self, "_idle_timer") and not self._locking:
            minutes = max(1, int(self._settings.get("session_timeout_minutes", 30)))
            self._idle_timer.start(minutes * 60 * 1000)

    def eventFilter(self, watched, event):
        if event.type() in {
            QEvent.Type.KeyPress,
            QEvent.Type.MouseButtonPress,
            QEvent.Type.MouseButtonDblClick,
            QEvent.Type.MouseMove,
            QEvent.Type.Wheel,
        }:
            self._restart_idle_timer()
        return super().eventFilter(watched, event)

    def _lock_session(self):
        if self._locking or not self.isVisible():
            return
        from permissionguard.ui.login import SessionLockDialog

        self._locking = True
        dialog = SessionLockDialog(self.user.username, self)
        if dialog.exec() == QDialog.DialogCode.Accepted and dialog.user.id == self.user.id:
            self.user = dialog.user
            self.user_label.setText(f"  {self.user.username}  \u2022  {self.user.role.title()}")
            self._locking = False
            self._restart_idle_timer()
            return
        self.close()

    def closeEvent(self, event):
        if self.worker and self.worker.isRunning():
            self.worker.cancel()
            if not self.worker.wait(5000):
                QMessageBox.information(
                    self,
                    "Scan stopping",
                    "The active scan is still stopping. Close PermissionGuard again in a moment.",
                )
                event.ignore()
                return
        self._idle_timer.stop()
        QApplication.instance().removeEventFilter(self)
        try:
            with SessionLocal() as session:
                AuthService(session).audit(self.user.id, "auth.logout", "")
        except Exception:
            pass
        event.accept()

    def header(self, title, subtitle=""):
        box = QVBoxLayout()
        h = QLabel(title)
        h.setObjectName("title")
        box.addWidget(h)
        if subtitle:
            s = QLabel(subtitle)
            s.setObjectName("muted")
            s.setWordWrap(True)
            box.addWidget(s)
        box.addSpacing(12)
        return box

    def base(self, title, subtitle=""):
        while self.stack.count():
            old = self.stack.widget(0)
            self.stack.removeWidget(old)
            old.deleteLater()
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(30, 26, 30, 26)
        lay.addLayout(self.header(title, subtitle))
        self.stack.addWidget(w)
        self.stack.setCurrentWidget(w)
        return w, lay

    def render_page(self, index):
        if index < 0:
            return
        page = NAV[index]
        if page == "Dashboard":
            self.page_dashboard()
        elif page == "APK Scanner":
            self.page_scanner()
        elif page == "Scan History":
            self.page_history()
        elif page == "Settings":
            self.page_settings()
        elif page == "File Integrity":
            self.page_integrity()
        elif page == "Reports Center":
            self.page_reports()
        elif page == "Application Comparison":
            self.page_comparison()
        elif page == "Security Knowledge Library":
            self.page_knowledge()
        elif page == "User Management":
            self.page_users()
        elif page == "Audit Logs":
            self.page_audit()
        elif page == "About PermissionGuard":
            self.page_about()
        else:
            self.page_scan_detail(page)

    def _load_scan(self):
        with SessionLocal() as s:
            sid = self.current_scan_id or s.scalar(select(Scan.id).order_by(Scan.id.desc()))
            return ScanService(s).get_scan(sid) if sid else None

    def page_dashboard(self):
        w, lay = self.base(
            "Security overview", "Offline analysis • local SQLite database • static results only"
        )
        with SessionLocal() as s:
            scans = list(s.scalars(select(Scan).order_by(Scan.started_at.desc()).limit(8)).unique())
            total = s.scalar(select(func.count(Scan.id))) or 0
            apps = s.scalar(select(func.count(Application.id))) or 0
            findings = s.scalar(select(func.count(Finding.id))) or 0
            permissions = s.scalar(select(func.count(ScanPermission.id))) or 0
            avg = s.scalar(select(func.avg(Scan.risk_score))) or 0
            last_completed = s.scalar(select(func.max(Scan.completed_at)))
            levels = {
                name: s.scalar(select(func.count(Scan.id)).where(Scan.risk_level == name)) or 0
                for name in ("Low", "Moderate", "High", "Critical")
            }
        cards = QHBoxLayout()
        light_theme = self._settings.get("theme") == "light"
        for title, value, color in [
            ("APK scans", total, "#38BDF8"),
            ("Unique apps", apps, "#10B981"),
            ("Findings", findings, "#F97316"),
            ("Average risk", f"{avg:.0f}/100", "#EAB308"),
        ]:
            card = QFrame()
            card.setStyleSheet(
                "QFrame{background:#FFFFFF;border-radius:10px;border:1px solid #D8E0EA}"
                if light_theme
                else "QFrame{background:#152235;border-radius:10px;border:1px solid #26364A}"
            )
            cl = QVBoxLayout(card)
            x = QLabel(title)
            x.setObjectName("muted")
            n = QLabel(str(value))
            n.setStyleSheet(f"font-size:24pt;font-weight:700;color:{color}")
            cl.addWidget(x)
            cl.addWidget(n)
            cards.addWidget(card)
        lay.addLayout(cards)
        lay.addSpacing(16)
        summary = QLabel(
            "Risk distribution   •   " + "    ".join(f"{k}: {v}" for k, v in levels.items())
        )
        summary.setStyleSheet(
            "background:#FFFFFF;padding:14px;border-radius:8px;border:1px solid #D8E0EA"
            if light_theme
            else "background:#152235;padding:14px;border-radius:8px"
        )
        lay.addWidget(summary)
        distribution = QFrame()
        distribution.setStyleSheet(
            "QFrame{background:#FFFFFF;border-radius:8px;padding:6px;border:1px solid #D8E0EA}"
            if light_theme
            else "QFrame{background:#152235;border-radius:8px;padding:6px}"
        )
        distribution_layout = QVBoxLayout(distribution)
        highest_level_count = max(levels.values(), default=0)
        for name, color in [
            ("Low", "#22C55E"),
            ("Moderate", "#EAB308"),
            ("High", "#F97316"),
            ("Critical", "#DC2626"),
        ]:
            row_layout = QHBoxLayout()
            row_layout.addWidget(QLabel(name), 1)
            bar = QProgressBar()
            bar.setRange(0, max(1, highest_level_count))
            bar.setValue(levels[name])
            bar.setFormat(f"{levels[name]} scans")
            bar.setStyleSheet(f"QProgressBar::chunk{{background:{color};border-radius:5px}}")
            row_layout.addWidget(bar, 4)
            distribution_layout.addLayout(row_layout)
        lay.addWidget(distribution)
        last_scan_text = last_completed.strftime("%Y-%m-%d %H:%M UTC") if last_completed else "None"
        lay.addWidget(
            QLabel(
                f"Permissions recorded: {permissions}    |    Last completed scan: {last_scan_text}"
                "    |    Analysis: offline static review"
            )
        )
        lay.addSpacing(16)
        lay.addWidget(QLabel("Recent scans"))
        if not scans:
            empty = QLabel(
                "No scans yet. Choose an APK to create your first local analysis record."
            )
            empty.setObjectName("muted")
            lay.addWidget(empty)
        table = QTableWidget(0, 5)
        table.setHorizontalHeaderLabels(["App", "Package", "Risk", "Score", "Status"])
        table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        for scan in scans:
            row = table.rowCount()
            table.insertRow(row)
            for col, val in enumerate(
                [
                    scan.application.app_name,
                    scan.application.package_name,
                    scan.risk_level,
                    scan.risk_score,
                    scan.scan_status,
                ]
            ):
                table.setItem(row, col, QTableWidgetItem(str(val)))
        table.cellDoubleClicked.connect(lambda r, c: self._open_table_scan(table, r))
        lay.addWidget(table, 1)
        quick = QPushButton("＋  Analyze an APK")
        quick.setObjectName("primary")
        quick.clicked.connect(self.choose_apk)
        lay.addWidget(quick, 0, Qt.AlignmentFlag.AlignLeft)

    def page_scanner(self):
        w, lay = self.base(
            "APK scanner",
            "Select or drop up to 50 APKs. Each is validated and analyzed sequentially without installation or execution.",
        )
        drop = APKDropFrame()
        drop.setStyleSheet(
            "QFrame{background:#FFFFFF;border:1px dashed #059669;border-radius:12px}"
            if self._settings.get("theme") == "light"
            else "QFrame{background:#111827;border:1px dashed #10B981;border-radius:12px}"
        )
        dl = QVBoxLayout(drop)
        label = QLabel("Drop APK files here or select files to begin")
        label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        label.setStyleSheet("font-size:17pt;padding:18px")
        dl.addWidget(label)
        b = QPushButton("Choose APK…")
        b.setObjectName("primary")
        b.clicked.connect(self.choose_apk)
        drop.files_dropped.connect(self.start_scan)
        dl.addWidget(b, 0, Qt.AlignmentFlag.AlignCenter)
        lay.addWidget(drop)
        self.scan_progress = QProgressBar()
        self.scan_progress.setRange(0, 0)
        self.scan_progress.hide()
        lay.addWidget(self.scan_progress)
        self.scan_cancel_button = QPushButton("Cancel batch")
        self.scan_cancel_button.setEnabled(False)
        self.scan_cancel_button.clicked.connect(self.cancel_scan)
        lay.addWidget(self.scan_cancel_button, 0, Qt.AlignmentFlag.AlignLeft)
        self.scan_output = QTextEdit()
        self.scan_output.setReadOnly(True)
        self.scan_output.setPlaceholderText(
            "Scan results and evidence will appear here. A declaration is not proof of runtime use."
        )
        lay.addWidget(self.scan_output, 1)

    def choose_apk(self):
        paths, _ = QFileDialog.getOpenFileNames(
            self, "Select Android APK", "", "Android packages (*.apk)"
        )
        if paths:
            if len(paths) > 50:
                QMessageBox.warning(
                    self, "Batch limit", "Select no more than 50 APK files per batch."
                )
                return
            self.start_scan(paths)

    def start_scan(self, paths):
        if self.worker and self.worker.isRunning():
            return
        paths = list(paths) if isinstance(paths, (list, tuple)) else [paths]
        if not paths:
            return
        if len(paths) > 50:
            QMessageBox.warning(self, "Batch limit", "Select no more than 50 APK files per batch.")
            return
        self.nav.setCurrentRow(1)
        self.scan_progress.setRange(0, len(paths))
        self.scan_progress.setValue(0)
        self.scan_progress.setFormat(f"0/{len(paths)}")
        self.scan_progress.show()
        self.scan_cancel_button.setEnabled(True)
        self.scan_cancel_button.show()
        self.nav.setEnabled(False)
        self.logout_button.setEnabled(False)
        self.scan_output.setText(f"Ready to analyze {len(paths)} APK file(s) sequentially.")
        with SessionLocal() as s:
            scan_settings = SettingsService(s).get_all(self.user.id)
        self.worker = ScanWorker(paths, self.user.id, scan_settings)
        self.worker.progress.connect(self.scan_progress_changed)
        self.worker.finished_batch.connect(self.scan_batch_done)
        self.worker.start()

    def cancel_scan(self):
        if self.worker and self.worker.isRunning():
            self.worker.cancel()
            self.scan_cancel_button.setEnabled(False)
            self.scan_output.append("Cancellation requested; stopping the active parser safely…")

    def scan_progress_changed(self, current, total, name):
        self.scan_progress.setValue(current)
        self.scan_progress.setFormat(f"{current}/{total}: {name}")

    def scan_batch_done(self, batch):
        self.scan_progress.hide()
        self.scan_cancel_button.setEnabled(False)
        self.scan_cancel_button.hide()
        self.nav.setEnabled(True)
        self.logout_button.setEnabled(True)
        lines = []
        completed = 0
        failed = 0
        for outcome in batch["outcomes"]:
            result = outcome.get("result")
            if result is None:
                failed += 1
                lines.append(
                    f"FAILED: {Path(outcome.get('path') or 'batch').name}\n{outcome['error']}"
                )
                continue
            completed += 1
            self.current_scan_id = result["scan_id"]
            lines.append(
                f"{Path(outcome['path']).name}\n"
                f"Scan #{result['scan_id']}  |  {result.get('app_name')}\n"
                f"Package: {result.get('package_name')}\n"
                f"Version: {result.get('version_name')}\n"
                f"Risk: {result['risk']['level']} ({result['risk']['score']}/100)\n"
                f"SHA-256: {result['hashes']['sha256']}\n"
                f"Permissions: {len(result.get('permissions', []))}  |  Findings: {len(result['findings'])}\n"
                f"Confidence: {result['analysis_confidence']}"
            )
        if batch["cancelled"]:
            lines.append("Batch cancelled. Completed scans remain in local history.")
        if len(batch["outcomes"]) == 1 and batch["outcomes"][0].get("result"):
            result = batch["outcomes"][0]["result"]
            permissions = "\n".join(result.get("permissions", [])) or "None"
            findings = (
                "\n\n".join(
                    f"[{item['severity']}] {item['rule_id']} - {item['title']}\n"
                    f"Evidence: {item['evidence']}\n{item['explanation']}"
                    for item in result["findings"]
                )
                or "No configured rule was triggered."
            )
            self.scan_output.setPlainText(
                f"APK: {Path(batch['outcomes'][0]['path']).name}\n"
                f"Scan #{result['scan_id']}\n"
                f"Application: {result.get('app_name')}\n"
                f"Package: {result.get('package_name')}\n"
                f"Version: {result.get('version_name')}\n"
                f"Risk: {result['risk']['level']} ({result['risk']['score']}/100)\n"
                f"SHA-256: {result['hashes']['sha256']}\n"
                f"\nDeclared permissions ({len(result.get('permissions', []))}):\n{permissions}"
                f"\n\nFindings:\n{findings}\n\n{result['analysis_confidence']}"
            )
        else:
            self.scan_output.setPlainText("\n\n".join(lines) or "No APK files were analyzed.")
        QMessageBox.information(
            self,
            "Batch analysis complete",
            f"Completed: {completed}   Failed: {failed}   Cancelled: {'yes' if batch['cancelled'] else 'no'}",
        )

    def page_history(self):
        w, lay = self.base(
            "Scan history",
            "Search locally stored scan records. APK files are not retained by default.",
        )
        search = QLineEdit()
        search.setPlaceholderText("Search app, package, or SHA-256…")
        lay.addWidget(search)
        table = QTableWidget(0, 7)
        table.setHorizontalHeaderLabels(
            ["ID", "Application", "Package", "Date", "Risk", "Score", "Status"]
        )
        table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        lay.addWidget(table, 1)

        def fill():
            table.setRowCount(0)
            with SessionLocal() as s:
                scans = ScanService(s).list_scans(search.text())
            for sc in scans:
                row = table.rowCount()
                table.insertRow(row)
                vals = [
                    sc.id,
                    sc.application.app_name,
                    sc.application.package_name,
                    sc.started_at.strftime("%Y-%m-%d %H:%M"),
                    sc.risk_level,
                    sc.risk_score,
                    sc.scan_status,
                ]
                for col, val in enumerate(vals):
                    table.setItem(row, col, QTableWidgetItem(str(val)))

        search.textChanged.connect(fill)
        table.cellDoubleClicked.connect(lambda r, c: self._open_table_scan(table, r))
        fill()
        buttons = QHBoxLayout()
        b = QPushButton("Open selected")
        b.clicked.connect(lambda: self._open_table_scan(table, table.currentRow()))
        d = QPushButton("Delete selected…")
        d.clicked.connect(lambda: self.delete_history(table, fill))
        buttons.addWidget(b)
        buttons.addWidget(d)
        lay.addLayout(buttons)

    def _open_table_scan(self, table, row):
        if row < 0 or not table.item(row, 0):
            return
        try:
            self.current_scan_id = int(table.item(row, 0).text())
        except ValueError:
            return
        self.nav.setCurrentRow(2)

    def delete_history(self, table, refresh):
        row = table.currentRow()
        if row < 0:
            return
        sid = int(table.item(row, 0).text())
        if (
            QMessageBox.question(self, "Delete scan", "Delete this scan record and its findings?")
            != QMessageBox.StandardButton.Yes
        ):
            return
        with SessionLocal() as s:
            ScanService(s).delete_scan(sid, self.user.id)
        refresh()

    def page_scan_detail(self, page):
        scan = self._load_scan()
        subtitle = (
            "Select a scan from Scan History or run a new analysis."
            if scan is None
            else f"Current scan #{scan.id}: {scan.application.app_name} • results are based on static evidence."
        )
        w, lay = self.base(page, subtitle)
        if scan is None:
            lay.addWidget(QLabel("No scan results are available yet."))
            return
        if page == "Permission Analyzer":
            table = QTableWidget(0, 7)
            table.setHorizontalHeaderLabels(
                [
                    "Permission",
                    "Category",
                    "Protection level",
                    "Description",
                    "Risk context",
                    "Recommended review",
                    "Grant status",
                ]
            )
            table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
            for item in scan.permissions:
                d = describe_permission(item.observed_permission_name)
                row = table.rowCount()
                table.insertRow(row)
                for col, val in enumerate(
                    [
                        d["name"],
                        d["category"],
                        d["protection_level"],
                        d["description"],
                        d["risk"],
                        d["recommendation"],
                        d["granted"],
                    ]
                ):
                    table.setItem(row, col, QTableWidgetItem(str(val)))
            lay.addWidget(table, 1)
        elif page == "Privacy Analysis":
            text = QTextEdit()
            text.setReadOnly(True)
            text.setPlainText(
                "Potential access indicated by declared permissions:\n\n"
                + "\n".join(
                    f"• {p.observed_permission_name}\n  {describe_permission(p.observed_permission_name)['description']}"
                    for p in scan.permissions
                )
                + "\n\nDeclarations do not prove access was granted or exercised."
            )
            lay.addWidget(text)
        elif page == "Security Findings":
            table = self.finding_table(scan)
            lay.addWidget(table, 1)
        elif page == "Malware Indicators":
            lay.addWidget(
                QLabel(
                    "Heuristic static indicators are limited to explicit manifest rules and bounded HTTP string inspection. No malware verdict is produced."
                )
            )
            lay.addWidget(self.finding_table(scan), 1)
        elif page == "Certificate Inspector":
            lay.addWidget(
                QLabel(
                    "Extracted certificate metadata and declared APK signature schemes. This does not verify the APK's cryptographic signature or establish trust."
                )
            )
            schemes = sorted(
                {s for cert in scan.certificates for s in cert.schemes.split(",") if s}
            )
            lay.addWidget(
                QLabel("Detected signature schemes: " + (", ".join(schemes) or "None reported"))
            )
            table = QTableWidget(0, 9)
            table.setHorizontalHeaderLabels(
                [
                    "Subject",
                    "Issuer",
                    "Serial number",
                    "SHA-256 fingerprint",
                    "Valid from",
                    "Valid until",
                    "Expiry status",
                    "Signature",
                    "Public key",
                ]
            )
            table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
            for cert in scan.certificates:
                row = table.rowCount()
                table.insertRow(row)
                values = [
                    cert.subject,
                    cert.issuer,
                    cert.serial_number,
                    cert.fingerprint_sha256,
                    cert.valid_from,
                    cert.valid_until,
                    self._certificate_expiry(cert.valid_until),
                    cert.signature_algorithm,
                    f"{cert.public_key_algorithm} ({cert.public_key_size or 'unknown'} bits)",
                ]
                for col, value in enumerate(values):
                    table.setItem(row, col, QTableWidgetItem(str(value)))
            if not scan.certificates:
                lay.addWidget(QLabel("No certificate metadata was extracted for this APK."))
            lay.addWidget(table, 1)
        elif page == "Manifest Viewer":
            viewer = QTextEdit()
            viewer.setReadOnly(True)
            viewer.setLineWrapMode(QTextEdit.LineWrapMode.NoWrap)
            viewer.setPlainText(scan.manifest_text or "No decoded manifest retained for this scan.")
            search_row = QHBoxLayout()
            search = QLineEdit()
            search.setPlaceholderText("Find text in manifest")
            next_match = QPushButton("Find next")
            previous_match = QPushButton("Find previous")
            next_match.clicked.connect(lambda: self.find_manifest_text(viewer, search.text()))
            previous_match.clicked.connect(
                lambda: self.find_manifest_text(viewer, search.text(), backwards=True)
            )
            search_row.addWidget(search, 1)
            search_row.addWidget(next_match)
            search_row.addWidget(previous_match)
            lay.addLayout(search_row)
            lay.addWidget(viewer, 1)
            b = QPushButton("Export decoded manifest…")
            b.clicked.connect(lambda: self.export_manifest(scan))
            lay.addWidget(b, 0, Qt.AlignmentFlag.AlignLeft)

    @staticmethod
    def _certificate_expiry(valid_until):
        try:
            expiry = datetime.fromisoformat(valid_until)
            if expiry.tzinfo is None:
                expiry = expiry.replace(tzinfo=UTC)
            return "Expired" if expiry < datetime.now(UTC) else "Current"
        except (TypeError, ValueError):
            return "Unknown"

    def find_manifest_text(self, viewer, query, backwards=False):
        if not query.strip():
            return
        flags = QTextDocument.FindFlag.FindBackward if backwards else QTextDocument.FindFlag(0)
        if not viewer.find(query, flags):
            QMessageBox.information(self, "Manifest search", "No further match was found.")

    def finding_table(self, scan):
        table = QTableWidget(0, 5)
        table.setHorizontalHeaderLabels(["Severity", "Rule", "Title", "Evidence", "Recommendation"])
        table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        for f in scan.findings:
            row = table.rowCount()
            table.insertRow(row)
            for c, v in enumerate([f.severity, f.rule_id, f.title, f.evidence, f.recommendation]):
                table.setItem(row, c, QTableWidgetItem(str(v)))
        return table

    def export_manifest(self, scan):
        export_dir = self._settings.get("default_export_dir") or ""
        p, _ = QFileDialog.getSaveFileName(
            self,
            "Export decoded manifest",
            str(Path(export_dir) / "AndroidManifest.xml") if export_dir else "AndroidManifest.xml",
            "XML (*.xml)",
        )
        if p:
            Path(p).write_text(scan.manifest_text, encoding="utf-8")

    def page_integrity(self):
        w, lay = self.base(
            "File integrity",
            "Streaming hashes are useful for comparison. MD5 and SHA-1 are legacy compatibility hashes, not modern security guarantees.",
        )
        choose = QPushButton("Select any file and calculate hashes…")
        lay.addWidget(choose, 0, Qt.AlignmentFlag.AlignLeft)
        out = QTextEdit()
        out.setReadOnly(True)
        lay.addWidget(out, 1)
        form = QFormLayout()
        expected = QLineEdit()
        expected.setPlaceholderText("SHA-256 fingerprint")
        actual = QLineEdit()
        actual.setPlaceholderText("Calculated SHA-256")
        actual.setReadOnly(True)
        copy_hash = QPushButton("Copy calculated SHA-256")
        copy_hash.clicked.connect(lambda: QApplication.clipboard().setText(actual.text()))
        compare = QPushButton("Compare hashes")
        result = QLabel("")
        form.addRow("Trusted fingerprint", expected)
        form.addRow("Calculated fingerprint", actual)
        form.addRow(copy_hash)
        form.addRow(compare, result)
        lay.addLayout(form)
        choose.clicked.connect(lambda: self.integrity(out, actual))
        compare.clicked.connect(
            lambda: result.setText(
                "Match"
                if expected.text().strip().lower() == actual.text().strip().lower()
                and expected.text().strip()
                else "Does not match"
            )
        )

    def integrity(self, out, actual=None):
        p, _ = QFileDialog.getOpenFileName(self, "Select file")
        if p:
            try:
                hashes = hash_file(p)
                out.setPlainText("\n".join(f"{k.upper()}: {v}" for k, v in hashes.items()))
                if actual is not None:
                    actual.setText(hashes["sha256"])
            except OSError as e:
                QMessageBox.warning(self, "Hash failed", str(e))

    def page_reports(self):
        w, lay = self.base(
            "Reports center",
            "Export a saved scan as sanitized JSON, formula-safe CSV, or PDF summary.",
        )
        scan = self._load_scan()
        if scan is None:
            lay.addWidget(QLabel("No saved scan is available."))
            return
        lay.addWidget(
            QLabel(f"Selected scan #{scan.id}: {scan.application.app_name} ({scan.risk_level})")
        )
        for label, ext, fn in [
            ("Export PDF report", "pdf", export_pdf),
            ("Export CSV report", "csv", export_csv),
            ("Export JSON report", "json", export_json),
        ]:
            b = QPushButton(label)
            b.clicked.connect(lambda _, e=ext, f=fn: self.export_report(scan, e, f))
            lay.addWidget(b, 0, Qt.AlignmentFlag.AlignLeft)
        lay.addStretch()

    def export_report(self, scan, ext, fn):
        export_dir = self._settings.get("default_export_dir") or ""
        suggested = f"PermissionGuard_scan_{scan.id}.{ext}"
        if export_dir:
            suggested = str(Path(export_dir) / suggested)
        p, _ = QFileDialog.getSaveFileName(
            self, "Save report", suggested, f"{ext.upper()} (*.{ext})"
        )
        if p:
            try:
                fn(scan, p)
                QMessageBox.information(self, "Report saved", p)
            except Exception as e:
                QMessageBox.warning(self, "Export failed", str(e))

    def page_comparison(self):
        w, lay = self.base(
            "Application comparison",
            "Compare two persisted scans and review changes in requested access and findings.",
        )
        with SessionLocal() as s:
            scans = list(s.scalars(select(Scan).order_by(Scan.id.desc()).limit(200)).unique())
        if len(scans) < 2:
            lay.addWidget(QLabel("At least two completed scans are required."))
            return
        a = QComboBox()
        b = QComboBox()
        for sc in scans:
            label = f"#{sc.id} {sc.application.app_name} — {sc.application.version_name}"
            a.addItem(label, sc.id)
            b.addItem(label, sc.id)
        form = QFormLayout()
        form.addRow("Earlier / left", a)
        form.addRow("Later / right", b)
        lay.addLayout(form)
        out = QTextEdit()
        out.setReadOnly(True)
        lay.addWidget(out, 1)

        def compare():
            with SessionLocal() as s:
                left = s.get(Scan, a.currentData())
                right = s.get(Scan, b.currentData())
                if left.id == right.id:
                    out.setPlainText("Select two different scans.")
                    return
                d = compare_scans(left, right)
                text = (
                    "Package identities match."
                    if d["same_package"]
                    else "Warning: package identities differ."
                ) + "\n\n"
                for key in (
                    "permissions_added",
                    "permissions_removed",
                    "findings_added",
                    "findings_removed",
                    "exported_added",
                    "exported_removed",
                    "certificate_fingerprints_added",
                    "certificate_fingerprints_removed",
                ):
                    text += (
                        key.replace("_", " ").title()
                        + ":\n"
                        + ("\n".join(d[key]) or "None")
                        + "\n\n"
                    )
                text += f"Risk score: {d['left']['risk']} → {d['right']['risk']}\nSHA-256: {d['left']['sha256']} → {d['right']['sha256']}"
                out.setPlainText(text)

        button = QPushButton("Compare selected scans")
        button.clicked.connect(compare)
        lay.addWidget(button, 0, Qt.AlignmentFlag.AlignLeft)

    def page_knowledge(self):
        import json

        data_path = Path(__file__).resolve().parents[1] / "data" / "knowledge_library.json"
        if not data_path.exists():
            data_path = Path(__file__).resolve().parents[2] / "data" / "knowledge_library.json"
        topics = json.loads(data_path.read_text(encoding="utf-8"))
        w, lay = self.base(
            "Security knowledge library",
            "Short offline learning notes for Android and information security.",
        )
        query = QLineEdit()
        query.setPlaceholderText("Filter topics…")
        lay.addWidget(query)
        table = QTableWidget(0, 3)
        table.setHorizontalHeaderLabels(["Topic", "Level", "Explanation"])
        table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        lay.addWidget(table, 1)

        def fill():
            table.setRowCount(0)
            for item in topics:
                if query.text().lower() not in (item["topic"] + item["summary"]).lower():
                    continue
                row = table.rowCount()
                table.insertRow(row)
                for c, v in enumerate([item["topic"], item["level"], item["summary"]]):
                    table.setItem(row, c, QTableWidgetItem(v))

        query.textChanged.connect(fill)
        fill()

    def page_users(self):
        w, lay = self.base(
            "User management",
            "Create and manage local accounts, roles, account status, and temporary lockouts.",
        )
        table = QTableWidget(0, 5)
        table.setHorizontalHeaderLabels(["Username", "Email", "Role", "Status", "Lockout"])
        table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        lay.addWidget(table)

        def refresh():
            table.setRowCount(0)
            try:
                with SessionLocal() as session:
                    users = AdminService(session).list_users(session.get(User, self.user.id))
            except PermissionError:
                table.setRowCount(0)
                QMessageBox.warning(self, "Access denied", "Administrator access is required.")
                return
            for user in users:
                row = table.rowCount()
                table.insertRow(row)
                locked = user.locked_until.isoformat() if user.locked_until else ""
                values = [user.username, user.email, user.role, user.account_status, locked]
                for column, value in enumerate(values):
                    item = QTableWidgetItem(str(value or ""))
                    if column == 0:
                        item.setData(Qt.ItemDataRole.UserRole, user.id)
                    table.setItem(row, column, item)

        refresh()
        form = QFormLayout()
        username = QLineEdit()
        email = QLineEdit()
        password = QLineEdit()
        password.setEchoMode(QLineEdit.EchoMode.Password)
        role = QComboBox()
        role.addItems(["analyst", "admin"])
        form.addRow("Username", username)
        form.addRow("Email", email)
        form.addRow("Temporary password", password)
        form.addRow("Role", role)
        lay.addLayout(form)
        b = QPushButton("Create account")
        b.clicked.connect(lambda: self.create_user(username, email, password, role))
        lay.addWidget(b, 0, Qt.AlignmentFlag.AlignLeft)

        controls = QHBoxLayout()
        target_role = QComboBox()
        target_role.addItems(["analyst", "admin"])
        set_role = QPushButton("Apply role")
        activate = QPushButton("Activate")
        deactivate = QPushButton("Deactivate")
        unlock = QPushButton("Clear lockout")
        refresh_button = QPushButton("Refresh")
        set_role.clicked.connect(
            lambda: self.admin_user_action(table, "role", target_role.currentText())
        )
        activate.clicked.connect(lambda: self.admin_user_action(table, "status", "active"))
        deactivate.clicked.connect(lambda: self.admin_user_action(table, "status", "inactive"))
        unlock.clicked.connect(lambda: self.admin_user_action(table, "unlock"))
        refresh_button.clicked.connect(refresh)
        for button in (target_role, set_role, activate, deactivate, unlock, refresh_button):
            controls.addWidget(button)
        lay.addLayout(controls)

    def admin_user_action(self, table, action, value=None):
        item = table.item(table.currentRow(), 0) if table.currentRow() >= 0 else None
        user_id = item.data(Qt.ItemDataRole.UserRole) if item else None
        if user_id is None:
            QMessageBox.information(self, "Select an account", "Choose a user row first.")
            return
        if action == "status" and value == "inactive":
            answer = QMessageBox.question(
                self,
                "Deactivate account",
                "This account will no longer be able to sign in. Continue?",
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
        try:
            with SessionLocal() as session:
                service = AdminService(session)
                actor = session.get(User, self.user.id)
                if action == "role":
                    service.set_role(actor, user_id, value)
                elif action == "status":
                    service.set_status(actor, user_id, value)
                elif action == "unlock":
                    service.unlock(actor, user_id)
            if user_id == self.user.id and action == "role":
                self.user.role = value
                self.user_label.setText(f"  {self.user.username}  \u2022  {self.user.role.title()}")
            self.render_page(14)
        except Exception as exc:
            QMessageBox.warning(self, "Account update failed", str(exc))

    def create_user(self, username, email, password, role):
        try:
            with SessionLocal() as s:
                service = AuthService(s)
                user = service.register(
                    s.get(User, self.user.id),
                    username.text(),
                    password.text(),
                    email.text(),
                    role.currentText(),
                )
                recovery_codes = service.generate_recovery_codes(user)
            QMessageBox.information(
                self,
                "Account created",
                "Provide the temporary password and these one-time recovery codes to the account owner using a secure channel. The codes are shown only once.\n\n"
                + "\n".join(recovery_codes),
            )
            self.render_page(14)
        except Exception as e:
            QMessageBox.warning(self, "Could not create account", str(e))

    def page_audit(self):
        w, lay = self.base("Audit logs", "Local account and administrative event history.")
        try:
            with SessionLocal() as s:
                rows = AdminService(s).list_audit(s.get(User, self.user.id), limit=500)
        except PermissionError:
            lay.addWidget(QLabel("Administrator access required."))
            return
        table = QTableWidget(0, 4)
        table.setHorizontalHeaderLabels(["Time", "User ID", "Action", "Details"])
        table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        for item in rows:
            r = table.rowCount()
            table.insertRow(r)
            for c, v in enumerate([item.timestamp, item.user_id, item.action, item.details]):
                table.setItem(r, c, QTableWidgetItem(str(v or "")))
        lay.addWidget(table, 1)

    def page_settings(self):
        w, lay = self.base("Settings", "Preferences are stored in the local SQLite database.")
        with SessionLocal() as s:
            settings = SettingsService(s).get_all(self.user.id)
        form = QFormLayout()
        theme = QComboBox()
        theme.addItems(["dark", "light"])
        theme.setCurrentText(settings["theme"])
        maxsize = QSpinBox()
        maxsize.setRange(1, 2048)
        maxsize.setValue(settings["max_apk_mb"])
        timeout = QSpinBox()
        timeout.setRange(15, 600)
        timeout.setValue(settings["scan_timeout_seconds"])
        idle_timeout = QSpinBox()
        idle_timeout.setRange(1, 480)
        idle_timeout.setValue(settings.get("session_timeout_minutes", 30))
        remember = QCheckBox("Retain decoded manifest text in scan history")
        remember.setChecked(settings["remember_manifest"])
        exp = QLineEdit(settings.get("default_export_dir", ""))
        choose = QPushButton("Browse…")
        choose.clicked.connect(
            lambda: exp.setText(
                QFileDialog.getExistingDirectory(self, "Default export location") or exp.text()
            )
        )
        folder = QHBoxLayout()
        folder.addWidget(exp, 1)
        folder.addWidget(choose)
        form.addRow("Theme", theme)
        form.addRow("Maximum APK size (MiB)", maxsize)
        form.addRow("Scan timeout (seconds)", timeout)
        form.addRow("Idle session lock (minutes)", idle_timeout)
        form.addRow("", remember)
        form.addRow("Default export directory", folder)
        lay.addLayout(form)
        b = QPushButton("Save settings")
        b.setObjectName("primary")

        def save():
            with SessionLocal() as s:
                svc = SettingsService(s)
                for key, value in [
                    ("theme", theme.currentText()),
                    ("max_apk_mb", maxsize.value()),
                    ("scan_timeout_seconds", timeout.value()),
                    ("session_timeout_minutes", idle_timeout.value()),
                    ("remember_manifest", remember.isChecked()),
                    ("default_export_dir", exp.text()),
                ]:
                    svc.set(key, value, self.user.id)
            self._settings.update(
                {
                    "theme": theme.currentText(),
                    "session_timeout_minutes": idle_timeout.value(),
                    "default_export_dir": exp.text(),
                }
            )
            self._apply_theme(theme.currentText())
            self._restart_idle_timer()
            QMessageBox.information(
                self,
                "Settings saved",
                "Preferences saved. File size, parser timeout, manifest retention, theme, and idle locking apply to this account.",
            )

        b.clicked.connect(save)
        reset_button = QPushButton("Reset preferences")

        def reset_preferences():
            with SessionLocal() as session:
                reset_values = SettingsService(session).reset(self.user.id)
            self._settings = reset_values
            self._apply_theme(reset_values["theme"])
            self._restart_idle_timer()
            self.render_page(15)

        reset_button.clicked.connect(reset_preferences)
        preference_buttons = QHBoxLayout()
        preference_buttons.addWidget(b)
        preference_buttons.addWidget(reset_button)
        lay.addLayout(preference_buttons)
        lay.addWidget(QLabel("User profile"))
        profile_form = QFormLayout()
        profile_email = QLineEdit(self.user.email or "")
        profile_form.addRow("Email (optional)", profile_email)
        lay.addLayout(profile_form)

        def save_profile():
            try:
                with SessionLocal() as session:
                    AuthService(session).update_profile(
                        session.get(User, self.user.id), profile_email.text()
                    )
                self.user.email = profile_email.text().strip()
                QMessageBox.information(self, "Profile updated", "Your email setting was saved.")
            except Exception as exc:
                QMessageBox.warning(self, "Profile update failed", str(exc))

        profile_button = QPushButton("Save profile")
        profile_button.clicked.connect(save_profile)
        lay.addWidget(profile_button, 0, Qt.AlignmentFlag.AlignLeft)
        lay.addWidget(QLabel("Account security"))
        password_form = QFormLayout()
        current_password = QLineEdit()
        current_password.setEchoMode(QLineEdit.EchoMode.Password)
        new_password = QLineEdit()
        new_password.setEchoMode(QLineEdit.EchoMode.Password)
        confirm_password = QLineEdit()
        confirm_password.setEchoMode(QLineEdit.EchoMode.Password)
        password_form.addRow("Current password", current_password)
        password_form.addRow("New password", new_password)
        password_form.addRow("Confirm new password", confirm_password)
        lay.addLayout(password_form)

        def change_password():
            if new_password.text() != confirm_password.text():
                QMessageBox.warning(self, "Password mismatch", "The new passwords do not match.")
                return
            try:
                with SessionLocal() as session:
                    AuthService(session).change_password(
                        session.get(User, self.user.id),
                        current_password.text(),
                        new_password.text(),
                    )
                current_password.clear()
                new_password.clear()
                confirm_password.clear()
                QMessageBox.information(self, "Password changed", "Your password was updated.")
            except Exception as exc:
                QMessageBox.warning(self, "Password change failed", str(exc))

        password_button = QPushButton("Change password")
        password_button.clicked.connect(change_password)
        recovery_button = QPushButton("Generate new recovery codes")

        def rotate_recovery_codes():
            answer = QMessageBox.question(
                self,
                "Replace recovery codes",
                "Existing recovery codes will stop working. Generate a new one-time set?",
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
            try:
                with SessionLocal() as session:
                    codes = AuthService(session).generate_recovery_codes(
                        session.get(User, self.user.id)
                    )
                QMessageBox.information(
                    self,
                    "Save recovery codes",
                    "These codes are shown once. Store them securely.\n\n" + "\n".join(codes),
                )
            except Exception as exc:
                QMessageBox.warning(self, "Could not create recovery codes", str(exc))

        recovery_button.clicked.connect(rotate_recovery_codes)
        account_buttons = QHBoxLayout()
        account_buttons.addWidget(password_button)
        account_buttons.addWidget(recovery_button)
        lay.addLayout(account_buttons)

        database_label = QLabel("Administrator database tools")
        lay.addWidget(database_label)
        database_buttons = QHBoxLayout()
        backup_button = QPushButton("Back up database")
        restore_button = QPushButton("Restore database backup")

        def make_backup():
            path, _ = QFileDialog.getSaveFileName(
                self, "Save database backup", "PermissionGuard_backup.sqlite3", "SQLite (*.sqlite3)"
            )
            if not path:
                return
            try:
                backup_database(path, self.user.id)
                QMessageBox.information(
                    self, "Backup created", f"Saved database backup to:\n{path}"
                )
            except Exception as exc:
                QMessageBox.warning(self, "Backup failed", str(exc))

        def load_backup():
            path, _ = QFileDialog.getOpenFileName(
                self, "Select database backup", "", "SQLite (*.sqlite3 *.db)"
            )
            if not path:
                return
            if self.worker and self.worker.isRunning():
                QMessageBox.warning(
                    self, "Scan active", "Wait for the current scan before restoring."
                )
                return
            answer = QMessageBox.question(
                self,
                "Replace local database",
                "This replaces current local users, scan history, and settings. Continue?",
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
            try:
                restore_database(path, self.user.id)
                QMessageBox.information(
                    self,
                    "Database restored",
                    "The database was restored. Sign in again to confirm this account exists in the backup.",
                )
                self._lock_session()
            except Exception as exc:
                QMessageBox.warning(self, "Restore failed", str(exc))

        backup_button.clicked.connect(make_backup)
        restore_button.clicked.connect(load_backup)
        database_buttons.addWidget(backup_button)
        database_buttons.addWidget(restore_button)
        lay.addLayout(database_buttons)
        if self.user.role != "admin":
            database_label.hide()
            backup_button.hide()
            restore_button.hide()
        lay.addStretch()

    def page_about(self):
        w, lay = self.base(
            "About PermissionGuard",
            "PermissionGuard — Intelligent Android Application Permission, Privacy and Security Risk Analysis System",
        )
        lay.addWidget(
            QLabel(
                f"Version {APP_VERSION}\n\nOffline-first educational static APK analyzer.\n\nIt inspects manifests, permission declarations, selected configuration, bounded strings, and cryptographic hashes. It does not install or execute APKs, perform dynamic analysis, or guarantee that an application is safe.\n\nApplication authentication protects normal app workflows. It cannot protect local database files from an operating-system administrator.\n\nApplication data directory: {DATA_DIR}"
            )
        )
        lay.addStretch()
