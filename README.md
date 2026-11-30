# PermissionGuard

**PermissionGuard - Intelligent Android Application Permission, Privacy and Security Risk Analysis System** includes an offline-first Windows desktop analyzer and a native Android companion for evidence-based static review of APK files. Neither edition installs or executes the APK under review or uploads it for analysis.

## Included features

- PySide6 desktop interface with dashboard, scanner, permission/privacy views, findings, certificate metadata, manifest viewer, integrity hashes, comparisons, history, reports, knowledge library, audit logs, user management, settings, and about page.
- First-launch administrator setup; Argon2id password hashes; failed-login lockout; one-time recovery codes; password changes; and idle session reauthentication.
- Administrator-enforced account creation, role/status changes, lockout clearing, last-active-admin protection, audit viewing, and verified SQLite backup/restore.
- Single or batch APK selection by file dialog or drag-and-drop, up to 50 sequential files, progress, and cancellation of the active parser.
- ZIP safety checks, child-process parsing with a timeout, package and manifest metadata, declared permissions, component inventory, certificate metadata, package indicators, streaming hashes, rule-based findings, and explainable heuristic risk scoring.
- Local scan history, scan comparison, searchable manifest text, and PDF/CSV/JSON exports.

Certificate details and declared signing schemes are extracted when available. APK signature verification is not implemented. Static results are indicators and do not establish whether permissions were granted or used, or whether an APK is safe.

## Quick start (Windows)

Install Python 3.12, then open PowerShell in this folder:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\setup.ps1
.\scripts\run.ps1
```

On first run, create a local administrator account. No default credentials are shipped. See [INSTALLATION.md](INSTALLATION.md) and [USER_GUIDE.md](USER_GUIDE.md).

## Android mobile edition

Download the installable **[PermissionGuard Android v1.1 APK](https://magenta-cat-dee2b1.netlify.app/downloads/PermissionGuard-v1.1.apk)** (Android 8.0+). The APK is also mirrored in [`releases/`](releases/). It is a debug-signed sideload/testing build, not a Play Store release. It scans APK metadata locally, can refresh its permission catalog over HTTPS, and exports a JSON report. It has a smaller feature set than the Windows desktop analyzer; see [the Android build and scope notes](android/README.md).

## Project website (Netlify)

The static project page is deployed at [magenta-cat-dee2b1.netlify.app](https://magenta-cat-dee2b1.netlify.app/). Netlify reads the publish directory from `netlify.toml`; there is no build command. The page links to both desktop and Android editions; APK analysis runs locally in the apps, not in the browser. The APK is also available directly from the public GitHub repository above.

## Project layout

```text
main.py                       Desktop entry point
permissionguard/core/         APK validation, parsing, analysis, scoring, comparison
permissionguard/database/     SQLAlchemy models and SQLite setup
permissionguard/security/     Argon2id and role checks
permissionguard/services/     Authentication, scanning, settings, admin, backup, reports
permissionguard/ui/           PySide6 login and application pages
data/                         Permission index, rules, tracker signatures, learning notes
tests/                        Unit, integration, and security regression tests
scripts/                      Setup, run, test, catalog generation, build scripts
packaging/                    PyInstaller and Inno Setup configuration
```

Application data is stored in the operating-system user data directory. APK contents are not saved as files by default. Decoded manifest text is retained only when the account's setting is enabled.

## Testing and build

Run `.\scripts\test.ps1` after setup. Current test and static-check results are recorded in [TESTING_REPORT.md](TESTING_REPORT.md). GitHub Actions runs the test suite, Ruff, and Bandit on pushes and pull requests.

Run `.\scripts\build.ps1` to create a PyInstaller executable. The Inno Setup recipe is `packaging/installer.iss` and requires Inno Setup Compiler (`ISCC.exe`). The current source has not been rebuilt into an EXE in this update, and genuine GUI screenshots have not been captured.

## Security scope

Parsing is local. The application does not install or execute APKs. ZIP entries are inspected without extraction. Static analysis cannot establish runtime behavior or detect every threat. Application authentication does not protect local database files from an operating-system administrator or another process running as the same Windows user. See [SECURITY.md](SECURITY.md), [SECURITY_MODEL.md](SECURITY_MODEL.md), and [LIMITATIONS.md](LIMITATIONS.md).
