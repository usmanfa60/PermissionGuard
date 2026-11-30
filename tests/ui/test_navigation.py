from types import SimpleNamespace

import pytest

pytest.importorskip("PySide6")
from permissionguard.database.connection import initialize_database
from permissionguard.ui.main_window import NAV, MainWindow


def test_window_navigation_items(qtbot):
    initialize_database()
    user = SimpleNamespace(id=1, username="test-user", role="admin")
    window = MainWindow(user)
    qtbot.addWidget(window)
    window.show()
    assert window.nav.count() == len(NAV) == 17
    window.nav.setCurrentRow(16)
    assert window.stack.currentWidget() is not None
    assert window.windowTitle().startswith("PermissionGuard")
