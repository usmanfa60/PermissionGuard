# PermissionGuard Android v1.2

PermissionGuard Android is a native Android companion for the Windows APK analyzer. It is a separate mobile application, not a conversion of the PySide6 desktop interface.

Download the v1.2 sideload APK from the [PermissionGuard website](https://magenta-cat-dee2b1.netlify.app/downloads/PermissionGuard-v1.2.apk) or the public GitHub mirror at [`releases/PermissionGuard-v1.2.apk`](https://github.com/usmanfa60/PermissionGuard/raw/refs/heads/main/releases/PermissionGuard-v1.2.apk). Verify its SHA-256 with [`PermissionGuard-v1.2.apk.sha256`](https://github.com/usmanfa60/PermissionGuard/blob/main/releases/PermissionGuard-v1.2.apk.sha256). This debug-signed build is for direct installation and testing; it is not a Play Store release.

## Mobile v1.2 features

- Select an installed app from an in-app searchable list; Gallery and file folders are never opened.
- A one-time notice explains that installed app names and package IDs are used only for the on-device chooser and are not uploaded.
- Copy the selected app's base APK into private cache with a 512 MB limit, validate the ZIP signature, calculate SHA-256, and remove the temporary copy after analysis.
- Read package label, package ID, version, min/target SDK, requested permissions, selected components, debug/backup/cleartext flags, and signer-certificate fingerprint metadata through Android's package parser.
- Explain declared permissions with the project's permission catalog, rule-based risk indicators, exported-component review, and JSON report export.
- Read app metadata through Android's package manager and scan locally without installing or executing anything. The report hashes the base APK; package metadata includes permissions and components reported for installed splits.
- The optional catalog refresh uses HTTPS to download only the public permission catalog; APK files and scan reports are never sent. Without internet, the bundled or cached catalog remains available.

The installed-app chooser uses Android's `QUERY_ALL_PACKAGES` permission because listing apps is central to this security scanner. The list stays on-device. Google Play treats this permission as restricted and requires a Play Console declaration for review; approval is not guaranteed. The risk score is a bounded heuristic, not a malware verdict. A signer fingerprint is metadata; the app does not validate APK signature trust. Mobile v1.2 does not include desktop features such as DEX/string scanning, dynamic analysis, account management, scan-history database, comparison, or PDF/CSV reports.

## Build

Requirements: JDK 17 or later, Android SDK Platform 37, and Android SDK Build Tools 36.0.0. The Gradle wrapper pins Gradle 9.6.0 and the Android Gradle Plugin is pinned in `build.gradle`.

From this `android` directory, run:

```powershell
.\gradlew.bat assembleDebug
```

The installable debug APK is generated at `app/build/outputs/apk/debug/app-debug.apk`. It is signed with Gradle's debug key for device testing and direct installation. A Play Store release needs a user-controlled release signing key; no signing secret is stored in this repository.

Set `ANDROID_HOME` or `ANDROID_SDK_ROOT` to the Android SDK directory if Gradle does not find it automatically. A machine-specific `local.properties` file is optional and should not be committed.
