package com.usmanfa60.permissionguard;

import java.util.ArrayList;
import java.util.List;

final class ApkReport {
    String fileName;
    String appLabel;
    String packageName;
    String analysisSource;
    String hashScope;
    String versionName;
    long versionCode;
    long fileSize;
    int minSdk;
    int targetSdk;
    String sha256;
    String signerSha256;
    boolean debuggable;
    boolean allowBackup;
    boolean cleartextTraffic;
    int riskScore;
    int permissionPoints;
    int privacyPoints;
    int securityPoints;
    String riskLevel;
    final List<String> permissions = new ArrayList<>();
    final List<Component> components = new ArrayList<>();
    final List<Finding> findings = new ArrayList<>();

    static final class Component {
        final String type;
        final String name;
        final boolean exported;
        final boolean permissionProtected;

        Component(String type, String name, boolean exported, boolean permissionProtected) {
            this.type = type;
            this.name = name;
            this.exported = exported;
            this.permissionProtected = permissionProtected;
        }
    }

    static final class Finding {
        final String title;
        final String severity;
        final String evidence;
        final String recommendation;
        final int points;

        Finding(String title, String severity, String evidence, String recommendation, int points) {
            this.title = title;
            this.severity = severity;
            this.evidence = evidence;
            this.recommendation = recommendation;
            this.points = points;
        }
    }
}
