# PermissionGuard Android v1.1

PermissionGuard Android is a native Android companion for the Windows APK analyzer. It is a separate mobile application, not a conversion of the PySide6 desktop interface.

Download the v1.1 sideload APK from the [PermissionGuard website](https://magenta-cat-dee2b1.netlify.app/downloads/PermissionGuard-v1.1.apk) or the public GitHub mirror at [`releases/PermissionGuard-v1.1.apk`](https://github.com/usmanfa60/PermissionGuard/raw/refs/heads/main/releases/PermissionGuard-v1.1.apk). Verify its SHA-256 with [`PermissionGuard-v1.1.apk.sha256`](https://github.com/usmanfa60/PermissionGuard/blob/main/releases/PermissionGuard-v1.1.apk.sha256). This debug-signed build is for direct installation and testing; it is not a Play Store release.

## Mobile v1.1 features

- Select one APK through Android's document picker; no broad storage permission is requested.
- Copy it into app-private cache with a 512 MB limit, validate the ZIP signature, calculate SHA-256, and remove the temporary copy after analysis.
- Read package label, package ID, version, min/target SDK, requested permissions, selected components, debug/backup/cleartext flags, and signer-certificate fingerprint metadata through Android's package parser.
- Explain declared permissions with the project's permission catalog, rule-based risk indicators, exported-component review, and JSON report export.
- Scan APKs locally without installing or executing them. The optional catalog refresh uses HTTPS to download only the public permission catalog; APK files and scan reports are never sent.

The app labels unknown permissions as unknown/custom. The risk score is a bounded heuristic, not a malware verdict. A signer fingerprint is metadata; the app does not validate APK signature trust. Mobile v1.1 does not include desktop features such as DEX/string scanning, dynamic analysis, account management, scan-history database, comparison, or PDF/CSV reports.

## Build

Requirements: JDK 17 or later, Android SDK Platform 37, and Android SDK Build Tools 36.0.0. The Gradle wrapper pins Gradle 9.6.0 and the Android Gradle Plugin is pinned in `build.gradle`.

From this `android` directory, run:

```powershell
.\gradlew.bat assembleDebug
```

The installable debug APK is generated at `app/build/outputs/apk/debug/app-debug.apk`. It is signed with Gradle's debug key for device testing and direct installation. A Play Store release needs a user-controlled release signing key; no signing secret is stored in this repository.

Set `ANDROID_HOME` or `ANDROID_SDK_ROOT` to the Android SDK directory if Gradle does not find it automatically. A machine-specific `local.properties` file is optional and should not be committed.
