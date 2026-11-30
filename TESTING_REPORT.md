# Testing report

## Current source validation

- **Execution date:** 2026-11-30
- **Environment:** Windows, Python 3.13.14, PySide6-Essentials 6.12.0, Androguard 4.1.4
- **Status:** Passed for the current source changes.

- `python -m pytest`: **27 passed in 6.96s** with `QT_QPA_PLATFORM=offscreen`.
- Ruff formatting completed; `ruff check permissionguard tests scripts database` passed.
- `bandit -q -r permissionguard -x permissionguard/ui` completed with no reported findings. UI modules were excluded from Bandit.
- A benign APK from the [official Androguard repository](https://github.com/androguard/androguard) was parsed through the cancellable child-process path: package `tests.androguard`, app name `TestsAndroguardApplication`, 174,896 bytes, zero declared permissions, five configured findings, one extracted certificate, and declared v1 signing scheme. This records metadata extraction only; signature verification is not performed.
- The same benign APK was scanned and persisted in a disposable SQLite database. PDF, CSV, and JSON exports were created successfully at 4,065 / 2,336 / 4,644 bytes. The temporary database and report files were removed after the check.

| Area | Current result |
|---|---|
| Hashing and score boundaries | Passed |
| Password hashing, login, lockout, admin authorization | Passed |
| Recovery codes, password change, last-admin checks, stale-role rejection | Passed |
| Settings reset | Passed |
| Admin-authorized database backup/restore and integrity handling | Passed |
| APK extension, ZIP, manifest, path, ratio and entry safety | Passed |
| Parser timeout and cancellation | Passed |
| Frozen parser dispatch | Passed |
| Scan persistence, certificate metadata, and CSV formula protection | Passed |
| Qt navigation smoke test | Passed |
| Benign APK parse and PDF/CSV/JSON exports | Passed |
| Current PyInstaller rebuild and Inno Setup installer | Not run |
| Genuine GUI screenshots | Not captured |

No real malware APK is included. Checked-in automated tests use synthetic benign ZIP fixtures only. The manual test APK was not added to the project.