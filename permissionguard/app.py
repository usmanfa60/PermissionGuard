import sys


def main():
    if len(sys.argv) >= 3 and sys.argv[1] == "--pg-parser":
        from permissionguard.core.isolated_parser import main as parser_main

        sys.argv = [sys.argv[0], sys.argv[2]]
        return parser_main()

    from PySide6.QtWidgets import QApplication, QDialog

    from permissionguard.database.connection import initialize_database
    from permissionguard.ui.login import LoginDialog
    from permissionguard.ui.main_window import STYLE, MainWindow
    from permissionguard.utils.logging_config import configure_logging

    configure_logging()
    initialize_database()
    app = QApplication(sys.argv)
    app.setApplicationName("PermissionGuard")
    app.setStyleSheet(STYLE)
    login = LoginDialog()
    if login.exec() != QDialog.DialogCode.Accepted:
        return 0
    window = MainWindow(login.user)
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
