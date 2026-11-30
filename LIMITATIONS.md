# Known limitations

PermissionGuard is a student project for local static APK review. Its controls and findings have defined limits:

- **Certificate inspector:** extracts certificate metadata and declared APK signature schemes when Androguard provides them. It does not cryptographically verify the APK signature, establish certificate trust, or prove a signing identity.
- **Analysis isolation:** Androguard runs in a child process with a timeout and cancellation, but the child has no OS memory quota or sandbox. ZIP validation and bounded indicator inspection run in-process on the worker thread.
- **Analyzer coverage:** static rules cover selected manifest flags, permissions, exported components, bounded HTTP strings, a small SDK-prefix list, and selected DEX API strings. They are not a full bytecode analysis, antivirus engine, or malware classifier. There is no dynamic analysis, runtime grant inspection, exhaustive tracking-SDK catalog, icon extraction, line-numbered manifest, or hidden-secret extraction.
- **Permission knowledge:** the offline index has 122 entries and category descriptions. Protection levels and behavior vary by Android version; consult the linked platform reference for definitive current details.
- **Risk model:** scores are deterministic educational heuristics. Category caps are fixed in code; administrators cannot edit scoring weights or rules through the UI. Scores are not probabilities and cannot establish that an app is safe.
- **Interface and policy:** dark and light themes, idle lock, per-account scan preferences, searchable manifest text, and risk distribution bars are available. There are no time-series charts, notification center, configurable retention policy, bulk history deletion, or editable archive/batch safety limits. The user profile editor currently supports an optional email only. Batch selection is limited to 50 files.
- **Database:** SQLite backup and restore use the SQLite backup API and integrity checks, and restore is restricted to an active administrator represented in the backup. Database encryption and versioned schema migrations are not implemented. The authentication screen cannot protect the database from the current OS user or an administrator.
- **Packaging and screenshots:** PyInstaller and Inno Setup configuration is included. The packaged GUI, installer, and genuine application screenshots have not been revalidated for this update.
- **Testing:** `TESTING_REPORT.md` records the current 27-test run, Ruff, Bandit, and benign APK/report integration check. The current PyInstaller EXE and Inno Setup installer have not been rebuilt.

Do not treat absence of findings as evidence that an APK is safe. Do not include private APKs, malware, credentials, or real user databases in a submission.