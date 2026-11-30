# Security model

## Controls implemented

- Argon2id password hashes with per-password salts; unique local first-admin setup; failed-login lockout; one-time scrypt-hashed recovery codes; and current-password verification for password changes.
- Same-account idle session reauthentication.
- Administrator checks in account and database backup/restore service methods; last-active-admin safeguards; account activation/deactivation; role changes; lockout clearing; and audit entries for account operations.
- SQLite foreign keys, SQLAlchemy bound parameters, and local-only analysis.
- Extension, ZIP, path, count, size, ratio, symlink, duplicate-name, CRC, and manifest checks.
- APK parser runs in a separate child process with a timeout and cooperative cancellation.
- Streaming SHA digests; no automatic APK extraction or execution.
- Sanitized CSV formula prefixes, escaped report text, and user-facing parser error messages without raw tracebacks.
- Read-only validation and SQLite integrity checks before restore; SQLite backup API for consistent snapshots.

## Limitations and residual risks

The child parser has no OS-enforced memory limit or sandbox. Some ZIP validation and bounded static inspection still run in the worker process. Database contents and decoded manifests are not encrypted. Application authentication cannot protect local files from a Windows administrator or another process running as the same Windows user. APK certificate metadata is extracted when supported, but APK signatures are not cryptographically verified. Static analysis can miss behavior and can report benign indicators. External links in the offline knowledge and rule data are not fetched during analysis.

Report vulnerabilities responsibly to the maintainers; do not submit malware samples or private APKs to this educational project.