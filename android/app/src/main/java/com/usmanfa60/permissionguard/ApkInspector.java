package com.usmanfa60.permissionguard;

import android.content.Context;
import android.content.pm.ActivityInfo;
import android.content.pm.ApplicationInfo;
import android.content.pm.ComponentInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ProviderInfo;
import android.content.pm.ServiceInfo;
import android.content.pm.Signature;
import android.content.pm.SigningInfo;
import android.os.Build;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

final class ApkInspector {
    static final long MAX_APK_BYTES = 512L * 1024L * 1024L;
    private static final String INTERNET = "android.permission.INTERNET";

    private ApkInspector() { }

    static ApkReport scanInstalled(Context context, String packageName, String sourcePath,
                                   String fileName) throws Exception {
        if (fileName == null || !fileName.toLowerCase(Locale.ROOT).endsWith(".apk")) {
            throw new IllegalArgumentException("The installed app APK could not be identified.");
        }
        if (packageName == null || packageName.trim().isEmpty()
                || sourcePath == null || sourcePath.trim().isEmpty()) {
            throw new IllegalArgumentException("Android did not provide the installed app package path.");
        }
        File source = new File(sourcePath);
        if (!source.isFile() || !source.canRead()) {
            throw new IllegalArgumentException("Android could not read this app's installed APK.");
        }

        File temp = File.createTempFile("permissionguard-", ".apk", context.getCacheDir());
        try (InputStream input = new FileInputStream(source)) {
            String digest = copyAndHash(input, temp);
            validateZipHeader(temp);
            return inspectInstalledPackage(context, temp, fileName, digest, packageName);
        } finally {
            // APK bytes are only kept in the app's private cache while parsing.
            //noinspection ResultOfMethodCallIgnored
            temp.delete();
        }
    }

    private static ApkReport inspectInstalledPackage(Context context, File baseApk,
                                                     String fileName, String digest,
                                                     String packageName) throws Exception {
        PackageManager packageManager = context.getPackageManager();
        int flags = PackageManager.GET_PERMISSIONS
                | PackageManager.GET_ACTIVITIES
                | PackageManager.GET_SERVICES
                | PackageManager.GET_RECEIVERS
                | PackageManager.GET_PROVIDERS;
        if (Build.VERSION.SDK_INT >= 28) {
            flags |= PackageManager.GET_SIGNING_CERTIFICATES;
        } else {
            flags |= PackageManager.GET_SIGNATURES;
        }

        PackageInfo info;
        if (Build.VERSION.SDK_INT >= 33) {
            info = packageManager.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(flags));
        } else {
            info = packageManager.getPackageInfo(packageName, flags);
        }
        if (info == null || info.applicationInfo == null || info.packageName == null) {
            throw new IllegalArgumentException("Android could not read this installed app's metadata.");
        }

        ApkReport report = new ApkReport();
        report.fileName = fileName;
        report.fileSize = baseApk.length();
        report.sha256 = digest;
        report.analysisSource = "Installed application";
        report.hashScope = "Base APK only";
        report.packageName = info.packageName;
        report.versionName = info.versionName == null || info.versionName.trim().isEmpty()
                ? "Not declared" : info.versionName;
        report.versionCode = Build.VERSION.SDK_INT >= 28
                ? info.getLongVersionCode() : info.versionCode;

        ApplicationInfo app = info.applicationInfo;
        CharSequence label;
        try {
            label = packageManager.getApplicationLabel(app);
        } catch (RuntimeException ex) {
            label = null;
        }
        report.appLabel = label == null || label.toString().trim().isEmpty()
                ? info.packageName : label.toString();
        report.minSdk = app.minSdkVersion;
        report.targetSdk = app.targetSdkVersion;
        report.debuggable = (app.flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
        report.allowBackup = (app.flags & ApplicationInfo.FLAG_ALLOW_BACKUP) != 0;
        report.cleartextTraffic = Build.VERSION.SDK_INT >= 23
                && (app.flags & ApplicationInfo.FLAG_USES_CLEARTEXT_TRAFFIC) != 0;

        if (info.requestedPermissions != null) {
            Set<String> unique = new HashSet<>(Arrays.asList(info.requestedPermissions));
            report.permissions.addAll(unique);
            report.permissions.sort(String.CASE_INSENSITIVE_ORDER);
        }
        collectComponents(report, info);
        report.signerSha256 = signerFingerprint(info);
        score(report);
        return report;
    }

    private static String copyAndHash(InputStream input, File target) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        long total = 0;
        try (FileOutputStream output = new FileOutputStream(target)) {
            byte[] buffer = new byte[64 * 1024];
            int count;
            while ((count = input.read(buffer)) != -1) {
                total += count;
                if (total > MAX_APK_BYTES) {
                    throw new IllegalArgumentException("APK exceeds the 512 MB mobile scan limit.");
                }
                digest.update(buffer, 0, count);
                output.write(buffer, 0, count);
            }
        }
        if (total == 0) {
            throw new IllegalArgumentException("The selected file is empty.");
        }
        return toHex(digest.digest());
    }

    private static void validateZipHeader(File file) throws Exception {
        try (FileInputStream input = new FileInputStream(file)) {
            int a = input.read();
            int b = input.read();
            int c = input.read();
            int d = input.read();
            boolean zip = a == 'P' && b == 'K'
                    && ((c == 3 && d == 4) || (c == 5 && d == 6) || (c == 7 && d == 8));
            if (!zip) {
                throw new IllegalArgumentException("The selected file is not a ZIP-based APK archive.");
            }
        }
    }

    private static void collectComponents(ApkReport report, PackageInfo info) {
        addComponents(report, info.activities, "Activity");
        addComponents(report, info.services, "Service");
        addComponents(report, info.receivers, "Receiver");
        addComponents(report, info.providers, "Provider");
    }

    private static void addComponents(ApkReport report, ComponentInfo[] components, String type) {
        if (components == null) return;
        for (ComponentInfo component : components) {
            if (component == null) continue;
            boolean protectedByPermission = hasComponentPermission(component);
            report.components.add(new ApkReport.Component(
                    type,
                    component.name == null ? "Unnamed component" : component.name,
                    component.exported,
                    protectedByPermission));
        }
    }

    private static boolean hasComponentPermission(ComponentInfo component) {
        if (component instanceof ActivityInfo) {
            return nonEmpty(((ActivityInfo) component).permission);
        }
        if (component instanceof ServiceInfo) {
            return nonEmpty(((ServiceInfo) component).permission);
        }
        if (component instanceof ProviderInfo) {
            ProviderInfo provider = (ProviderInfo) component;
            return nonEmpty(provider.readPermission) || nonEmpty(provider.writePermission);
        }
        return false;
    }

    private static boolean nonEmpty(String value) {
        return value != null && !value.trim().isEmpty();
    }

    private static String signerFingerprint(PackageInfo info) throws Exception {
        Signature[] signatures = null;
        if (Build.VERSION.SDK_INT >= 28 && info.signingInfo != null) {
            SigningInfo signingInfo = info.signingInfo;
            signatures = signingInfo.hasMultipleSigners()
                    ? signingInfo.getApkContentsSigners()
                    : signingInfo.getSigningCertificateHistory();
        } else if (info.signatures != null) {
            signatures = info.signatures;
        }
        if (signatures == null || signatures.length == 0 || signatures[0] == null) return null;
        return toHex(MessageDigest.getInstance("SHA-256").digest(signatures[0].toByteArray()));
    }

    private static void score(ApkReport report) {
        int permissionPoints = 0;
        Set<String> permissions = new HashSet<>(report.permissions);
        boolean sensitive = false;
        for (String permission : report.permissions) {
            int weight = permissionWeight(permission);
            permissionPoints += weight;
            sensitive |= weight >= 6;
        }
        permissionPoints = Math.min(35, permissionPoints);

        int privacyPoints = 0;
        if (permissions.contains(INTERNET)) {
            if (permissions.contains("android.permission.RECORD_AUDIO")) privacyPoints += 5;
            if (permissions.contains("android.permission.ACCESS_FINE_LOCATION")
                    || permissions.contains("android.permission.ACCESS_BACKGROUND_LOCATION")) {
                privacyPoints += 5;
            }
            if (permissions.contains("android.permission.READ_CONTACTS")) privacyPoints += 3;
            if (permissions.contains("android.permission.READ_SMS")
                    || permissions.contains("android.permission.SEND_SMS")) privacyPoints += 5;
        }
        privacyPoints = Math.min(20, privacyPoints);
        if (privacyPoints > 0) {
            report.findings.add(new ApkReport.Finding(
                    "Network access combined with privacy-sensitive declarations", "Medium",
                    "The manifest declares INTERNET together with one or more sensitive permission groups.",
                    "Check whether each combination is necessary for the app's stated features.", privacyPoints));
        }

        int securityPoints = 0;
        if (report.debuggable) {
            securityPoints += 12;
            report.findings.add(new ApkReport.Finding(
                    "Debuggable application", "High",
                    "The manifest marks the application as debuggable.",
                    "Disable android:debuggable in production builds.", 12));
        }
        if (report.cleartextTraffic) {
            securityPoints += 8;
            report.findings.add(new ApkReport.Finding(
                    "Cleartext traffic allowed", "Medium",
                    "Android package metadata indicates cleartext traffic is permitted.",
                    "Use HTTPS and review the network security configuration.", 8));
        }
        if (report.targetSdk > 0 && report.targetSdk < 26) {
            securityPoints += 8;
            report.findings.add(new ApkReport.Finding(
                    "Very old target SDK", "High",
                    "Target SDK is " + report.targetSdk + ". Older targets may miss modern platform protections.",
                    "Update the target SDK and test behavior against current Android releases.", 8));
        } else if (report.targetSdk > 0 && report.targetSdk < 33) {
            securityPoints += 4;
            report.findings.add(new ApkReport.Finding(
                    "Older target SDK", "Medium",
                    "Target SDK is " + report.targetSdk + ". Some newer Android protections may not apply.",
                    "Review current target SDK requirements and update when practical.", 4));
        }

        int unprotectedExported = 0;
        for (ApkReport.Component component : report.components) {
            if (component.exported && !component.permissionProtected) unprotectedExported++;
        }
        int exportedPoints = Math.min(15, unprotectedExported * 3);
        if (exportedPoints > 0) {
            securityPoints += exportedPoints;
            report.findings.add(new ApkReport.Finding(
                    "Exported components without a declared permission", "Medium",
                    unprotectedExported + " exported component(s) have no component-level permission in parsed metadata.",
                    "Review whether each component must be exported and whether callers need permission checks.",
                    exportedPoints));
        }
        if (report.allowBackup && sensitive) {
            securityPoints += 5;
            report.findings.add(new ApkReport.Finding(
                    "Backup enabled with sensitive permissions", "Low",
                    "The package allows backup and declares at least one higher-impact permission.",
                    "Review backup rules and the sensitivity of data stored by the application.", 5));
        }
        securityPoints = Math.min(45, securityPoints);

        report.permissionPoints = permissionPoints;
        report.privacyPoints = privacyPoints;
        report.securityPoints = securityPoints;
        report.riskScore = Math.min(100, permissionPoints + privacyPoints + securityPoints);
        if (report.riskScore < 25) report.riskLevel = "Low";
        else if (report.riskScore < 50) report.riskLevel = "Moderate";
        else if (report.riskScore < 75) report.riskLevel = "High";
        else report.riskLevel = "Critical";

        // Keep unused signing metadata explicit; its absence is not a malware verdict.
        if (report.signerSha256 == null) {
            report.findings.add(new ApkReport.Finding(
                    "Signing certificate metadata unavailable", "Info",
                    "The Android package parser did not return a signer certificate fingerprint.",
                    "Inspect the APK with a dedicated signature-verification tool if signature trust matters.", 0));
        }
    }

    static int permissionWeight(String permission) {
        switch (permission) {
            case "android.permission.SEND_SMS": return 12;
            case "android.permission.READ_SMS":
            case "android.permission.READ_CALL_LOG":
            case "android.permission.ACCESS_BACKGROUND_LOCATION":
            case "android.permission.MANAGE_EXTERNAL_STORAGE":
            case "android.permission.REQUEST_INSTALL_PACKAGES": return 10;
            case "android.permission.RECEIVE_SMS":
            case "android.permission.READ_CONTACTS":
            case "android.permission.ACCESS_FINE_LOCATION":
            case "android.permission.RECORD_AUDIO":
            case "android.permission.SYSTEM_ALERT_WINDOW": return 8;
            case "android.permission.CAMERA":
            case "android.permission.WRITE_CONTACTS":
            case "android.permission.READ_PHONE_STATE":
            case "android.permission.QUERY_ALL_PACKAGES": return 6;
            case "android.permission.ACCESS_COARSE_LOCATION":
            case "android.permission.WRITE_EXTERNAL_STORAGE":
            case "android.permission.BLUETOOTH_SCAN":
            case "android.permission.BLUETOOTH_CONNECT": return 4;
            case "android.permission.READ_MEDIA_IMAGES":
            case "android.permission.READ_MEDIA_VIDEO":
            case "android.permission.READ_MEDIA_AUDIO":
            case "android.permission.RECEIVE_BOOT_COMPLETED": return 2;
            default: return 0;
        }
    }

    private static String toHex(byte[] bytes) {
        StringBuilder result = new StringBuilder(bytes.length * 2);
        for (byte value : bytes) result.append(String.format(Locale.ROOT, "%02X", value & 0xff));
        return result.toString();
    }
}
