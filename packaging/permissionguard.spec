from pathlib import Path
from PyInstaller.utils.hooks import collect_data_files

ROOT = Path(SPECPATH).resolve().parent
datas = collect_data_files("androguard", include_py_files=False)
datas += collect_data_files("argon2", include_py_files=False)
datas += collect_data_files("sqlalchemy", include_py_files=False)
datas += collect_data_files("PySide6", include_py_files=False)
hiddenimports = ["androguard.misc", "PySide6.QtSvg"]
binaries = []
datas += [
    (str(ROOT / "data"), "data"),
    (str(ROOT / "permissionguard" / "data"), "permissionguard/data"),
    (str(ROOT / "assets"), "assets"),
]
a = Analysis(
    [str(ROOT / "main.py")],
    pathex=[str(ROOT)],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["pytest", "matplotlib"],
    noarchive=False,
    optimize=1,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="PermissionGuard",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
