import re

from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
)

from permissionguard.database.connection import SessionLocal
from permissionguard.services.auth_service import AuthService


class LoginDialog(QDialog):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("PermissionGuard — Sign in")
        self.setFixedWidth(440)
        self.user = None
        with SessionLocal() as session:
            self.setup_mode = AuthService(session).needs_setup()

        layout = QVBoxLayout(self)
        title = QLabel("◈  PermissionGuard")
        title.setStyleSheet("font-size:22pt;font-weight:700;color:#10B981;padding:8px")
        layout.addWidget(title)
        hint = QLabel(
            "Create the first local administrator account."
            if self.setup_mode
            else "Sign in to your local analysis workspace."
        )
        hint.setWordWrap(True)
        layout.addWidget(hint)

        form = QFormLayout()
        self.username = QLineEdit()
        self.password = QLineEdit()
        self.password.setEchoMode(QLineEdit.EchoMode.Password)
        self.strength = QLabel("Use at least 12 characters.")
        self.password.textChanged.connect(self._show_strength)
        self.show_password = QCheckBox("Show password")
        self.show_password.toggled.connect(self._toggle_password)
        form.addRow("Username", self.username)
        form.addRow("Password", self.password)
        form.addRow("Strength", self.strength)
        form.addRow("", self.show_password)
        if self.setup_mode:
            self.email = QLineEdit()
            form.addRow("Email (optional)", self.email)
        else:
            self.email = None
        layout.addLayout(form)

        buttons = QHBoxLayout()
        self.submit_button = QPushButton("Create administrator" if self.setup_mode else "Sign in")
        self.submit_button.setObjectName("primary")
        self.submit_button.clicked.connect(self.submit)
        buttons.addWidget(self.submit_button)
        if not self.setup_mode:
            recover = QPushButton("Recover account…")
            recover.clicked.connect(self.open_recovery)
            buttons.addWidget(recover)
        layout.addLayout(buttons)

    def _toggle_password(self, visible):
        self.password.setEchoMode(
            QLineEdit.EchoMode.Normal if visible else QLineEdit.EchoMode.Password
        )

    def _show_strength(self, password):
        score = sum(
            [
                len(password) >= 12,
                bool(re.search(r"[a-z]", password)),
                bool(re.search(r"[A-Z]", password)),
                bool(re.search(r"\d", password)),
                bool(re.search(r"[^A-Za-z0-9]", password)),
            ]
        )
        label = "Weak" if score < 3 else "Fair" if score < 4 else "Strong"
        self.strength.setText(label if password else "Use at least 12 characters.")

    def submit(self):
        try:
            with SessionLocal() as session:
                service = AuthService(session)
                if self.setup_mode:
                    self.user = service.create_initial_admin(
                        self.username.text(), self.password.text(), self.email.text()
                    )
                    recovery_codes = service.generate_recovery_codes(self.user)
                else:
                    self.user = service.login(self.username.text(), self.password.text())
                    recovery_codes = []
            if self.user is None:
                QMessageBox.warning(
                    self,
                    "Sign in failed",
                    "Credentials are incorrect, account is inactive, or temporary lockout is active.",
                )
                return
            if recovery_codes:
                QMessageBox.information(
                    self,
                    "Save your recovery codes",
                    "These one-time recovery codes are shown only once. Store them somewhere safe.\n\n"
                    + "\n".join(recovery_codes),
                )
            self.accept()
        except Exception as exc:
            QMessageBox.warning(self, "Account setup failed", str(exc))

    def open_recovery(self):
        dialog = RecoveryDialog(self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            QMessageBox.information(
                self,
                "Password recovered",
                "Your password was changed. Sign in with it and generate new recovery codes from Settings.",
            )


class SessionLockDialog(QDialog):
    """Require the same account to reauthenticate after idle locking."""

    def __init__(self, username, parent=None):
        super().__init__(parent)
        self.setWindowTitle("PermissionGuard — Session locked")
        self.setFixedWidth(400)
        self.user = None
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("Your session was locked after inactivity."))
        form = QFormLayout()
        self.username = QLineEdit(username)
        self.username.setReadOnly(True)
        self.password = QLineEdit()
        self.password.setEchoMode(QLineEdit.EchoMode.Password)
        form.addRow("Account", self.username)
        form.addRow("Password", self.password)
        layout.addLayout(form)
        buttons = QHBoxLayout()
        unlock = QPushButton("Unlock session")
        unlock.setObjectName("primary")
        unlock.clicked.connect(self.submit)
        exit_button = QPushButton("Exit")
        exit_button.clicked.connect(self.reject)
        buttons.addWidget(unlock)
        buttons.addWidget(exit_button)
        layout.addLayout(buttons)
        self.password.returnPressed.connect(self.submit)

    def submit(self):
        try:
            with SessionLocal() as session:
                self.user = AuthService(session).login(self.username.text(), self.password.text())
            if self.user is None:
                QMessageBox.warning(
                    self, "Unlock failed", "Password is incorrect or the account is locked."
                )
                self.password.clear()
                return
            self.accept()
        except Exception as exc:
            QMessageBox.warning(self, "Unlock failed", str(exc))


class RecoveryDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Recover local account")
        self.setFixedWidth(440)
        layout = QVBoxLayout(self)
        form = QFormLayout()
        self.username = QLineEdit()
        self.code = QLineEdit()
        self.new_password = QLineEdit()
        self.new_password.setEchoMode(QLineEdit.EchoMode.Password)
        self.confirm_password = QLineEdit()
        self.confirm_password.setEchoMode(QLineEdit.EchoMode.Password)
        form.addRow("Username", self.username)
        form.addRow("One-time recovery code", self.code)
        form.addRow("New password", self.new_password)
        form.addRow("Confirm password", self.confirm_password)
        layout.addLayout(form)
        submit = QPushButton("Recover password")
        submit.clicked.connect(self.submit)
        layout.addWidget(submit)

    def submit(self):
        if self.new_password.text() != self.confirm_password.text():
            QMessageBox.warning(self, "Password mismatch", "The new passwords do not match.")
            return
        try:
            with SessionLocal() as session:
                success = AuthService(session).recover_password(
                    self.username.text(), self.code.text(), self.new_password.text()
                )
            if not success:
                QMessageBox.warning(
                    self, "Recovery failed", "The username or recovery code is invalid."
                )
                return
            self.accept()
        except Exception as exc:
            QMessageBox.warning(self, "Recovery failed", str(exc))
