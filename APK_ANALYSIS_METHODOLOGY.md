# APK analysis methodology

## Intake and integrity

Each selected APK is validated as a regular `.apk` file, checked against the configured size limit, opened as a ZIP, required to contain `AndroidManifest.xml`, and checked for bounded entry count, total uncompressed size, compression ratio, safe relative paths, symbolic links, duplicate member names, and CRC integrity. SHA-256, SHA-512, SHA-1, and MD5 use streaming reads; SHA-1 and MD5 are compatibility values only.

## Metadata and rules

Androguard parses the APK in a child interpreter. The parent applies a configurable timeout and can terminate the active parser on cancellation. The parser returns package name, app name, version, SDK values, manifest application flags, permissions, components, component names, declared signing schemes, and certificate metadata when available. The app does not verify the APK signature cryptographically.

Rules inspect explicit debuggable and cleartext flags, legacy target SDK, context-dependent backup configuration, exported components without a declared permission, selected sensitive permission declarations and combinations, unencrypted HTTP strings, selected sensitive API references in bounded DEX strings, and a small versioned set of analytics SDK package prefixes. Strings and SDK names are indicators; they do not prove that code ran or data was transmitted. Static scans do not extract or display secrets.

The offline permission index contains 122 entries. It provides category context and links to Android's [Manifest.permission reference](https://developer.android.com/reference/android/Manifest.permission). Exact protection levels are left as version-dependent references rather than guessed.

## Score

Findings are deduplicated by rule ID, mapped to deterministic points, capped by category maxima (permission/configuration/privacy/indicator/signing: 35/25/20/10/10), and capped at 100. Confidence is reported separately. The score is not a malware probability. A completed scan does not mean the APK is safe.

## Limits

There is no dynamic behavior analysis, full DEX call graph, runtime permission-grant inspection, comprehensive SDK catalog, APK signature verification, or malware classification. Parser memory is not OS-limited. Android behavior varies by target SDK and device release. See [LIMITATIONS.md](LIMITATIONS.md).