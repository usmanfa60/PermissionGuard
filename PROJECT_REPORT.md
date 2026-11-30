# PermissionGuard - Project Report

## Abstract

PermissionGuard is an offline-first desktop application for static review of Android APK metadata. It validates package archives, inspects selected manifest and bounded DEX/string indicators, describes declared permissions, computes a transparent heuristic score, and persists results locally for review and export.

## Problem statement and objectives

Android users and students need a clear view of declared permissions and selected package configuration before installation. The project demonstrates safe input handling, local persistence, authentication, evidence-based static rules, explainable findings, reporting, administration, and desktop UI design without executing an APK.

## Scope

Implemented workflows include local account setup and recovery, single and batch APK scanning, ZIP safety checks, parser timeout and cancellation, permission/privacy findings, selected security-configuration rules, certificate metadata extraction, file hashes, local history, comparisons, reports, user administration, idle session lock, settings, and SQLite backup/restore.

The analyzer is deliberately limited to static evidence. It does not provide a malware verdict, dynamic behavior coverage, complete DEX analysis, or cryptographic APK signature verification.

## Requirements

Functional requirements include local authentication and recovery; validating and scanning APK files; extracting available metadata; displaying declared permissions and evidence-based findings; persisting history; comparing scans; calculating file hashes; exporting reports; managing user accounts; and saving preferences.

Non-functional requirements include offline analysis, a responsive worker-based interface, local SQLite, no APK installation/execution, bounded archive handling, a parser timeout, understandable findings, and no shipped administrator credential.

## Technology and architecture

Python 3.11+, PySide6, Androguard, SQLAlchemy/SQLite, Argon2id, Platformdirs, ReportLab, pytest, and PyInstaller. The UI calls service methods; a worker validates each archive and delegates manifest parsing to a child process. Deterministic rules are scored and persisted; exporters write local files.

## Risk and security approach

Findings cite observed manifest or bounded archive evidence. The score is a capped heuristic, not a probability. Passwords and recovery-code hashes are not stored in plaintext. ZIP members are not extracted. Application authentication cannot protect local files from an OS administrator or another process running as the same Windows user.

## Testing

`TESTING_REPORT.md` records the current 27-test run, static checks, and benign APK/report integration check. The current EXE and installer have not been rebuilt. GitHub Actions is configured to run the suite, Ruff, and Bandit after pushes and pull requests.

## Known limitations

See `LIMITATIONS.md` for the constraints on parser isolation, Android analysis coverage, fixed scoring weights, database migrations/encryption, packaging, and genuine screenshots.

## Conclusion and future work

PermissionGuard provides a real local analysis and reporting workflow while keeping findings tied to observed static evidence. Future work includes OS-enforced parser resource limits, versioned migrations, broader documented Android rules and SDK signatures, richer dashboard charts, adjustable policy weights, packaged GUI/installer validation, and genuine application screenshots.
