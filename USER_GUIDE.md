# User guide

## First launch, sign in, and recovery

The first launch asks you to create a local administrator account. Passwords must have at least 12 characters. Initial setup shows one-time recovery codes; save them because they are not stored in plaintext. Later launches require local authentication. Five consecutive failed attempts trigger a temporary 15-minute lockout. Administrators can create analyst or administrator accounts from User Management.

Settings lets you change your password, rotate recovery codes, choose a 1-to-480-minute idle lock, and select dark or light theme. After idle locking, the same account must reauthenticate. Recovery codes can be used from the sign-in screen to set a new password; each code works once.

## Analyze APKs

1. Open **APK Scanner** and choose one or more `.apk` files, or drop APK files onto the drop area. A batch can contain up to 50 files and runs sequentially.
2. PermissionGuard checks the extension, ZIP structure, manifest entry, archive paths, entry count, sizes, compression ratios, symbolic links, duplicate names, and CRCs.
3. A child process invokes Androguard to decode package metadata. PermissionGuard does not install or execute the package.
4. Follow progress and use **Cancel batch** to stop the active parser. Scans that finished before cancellation remain in local history.
5. Results show metadata, declared permissions, selected evidence-based findings, heuristic score, and hashes. Failed files are listed with an error message; other files in the batch continue.

Only declared permissions are observed. Static analysis cannot determine whether users granted those permissions or whether code used them.

## Review and compare

Permission Analyzer describes the selected scan's requested permissions. Privacy Analysis shows potential access areas. Security Findings lists configured rules. Malware Indicators shows limited bounded heuristics. Certificate Inspector displays extracted metadata and declared signature schemes where available; it does not verify the APK signature. Manifest Viewer shows decoded XML as plain text and supports text search and export.

Application Comparison compares two stored scans and lists added/removed permissions, findings, exported components, and certificate fingerprints when available.

## Hashes and reports

File Integrity computes streaming SHA-256, SHA-512, SHA-1, and MD5 hashes for any selected file. SHA-1 and MD5 are compatibility values only. Reports Center exports the current scan as PDF, CSV, or JSON. CSV cells are protected against common spreadsheet formula prefixes. The default export folder is configurable in Settings.

## History, administration, and backups

Scan History searches by app, package, or SHA-256. Individual scan records can be deleted. Administrators can create accounts, change role/status, clear lockouts, inspect audit logs, and back up or restore the local SQLite database. The last active administrator cannot be demoted or deactivated. Restore requires the current administrator account to be active in the selected backup and replaces current users, scans, and settings. Store backups securely.

Settings persist theme, maximum APK size, parser timeout, idle session timeout, manifest retention, and default export directory. Use Reset preferences to return these values to defaults. These apply to the current account and subsequent scans.

## Interpretation

Scores are educational, deterministic heuristics. They are not malware probabilities. An informational finding may be legitimate for the app's purpose. Absence of findings does not mean an APK is safe.