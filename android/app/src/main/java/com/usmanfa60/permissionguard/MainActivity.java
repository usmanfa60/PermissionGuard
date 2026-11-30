package com.usmanfa60.permissionguard;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Bundle;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.view.Gravity;
import android.view.View;
import android.view.Window;
import android.widget.Button;
import android.widget.BaseAdapter;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.ProgressBar;
import android.widget.SearchView;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TimeZone;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public final class MainActivity extends Activity {
    private static final int REQUEST_EXPORT_REPORT = 101;
    private static final String CATALOG_URL = "https://raw.githubusercontent.com/usmanfa60/PermissionGuard/refs/heads/main/data/permission_catalog.json";
    private static final String CATALOG_CACHE_NAME = "permission_catalog_cache.json";
    private static final String APP_LIST_PREFS = "installed_app_list_consent";
    private static final String APP_LIST_CONSENT_KEY = "disclosed_and_accepted";
    private static final int MAX_CATALOG_SIZE_BYTES = 512 * 1024;
    private static final int COLOR_BG = Color.rgb(11, 18, 32);
    private static final int COLOR_PANEL = Color.rgb(17, 27, 44);
    private static final int COLOR_CARD = Color.rgb(21, 34, 53);
    private static final int COLOR_LINE = Color.rgb(39, 55, 75);
    private static final int COLOR_TEXT = Color.rgb(241, 245, 249);
    private static final int COLOR_MUTED = Color.rgb(154, 171, 192);
    private static final int COLOR_GREEN = Color.rgb(74, 222, 168);
    private static final int COLOR_BLUE = Color.rgb(112, 202, 255);
    private static final int COLOR_AMBER = Color.rgb(243, 198, 109);
    private static final int COLOR_RED = Color.rgb(248, 113, 113);
    private static final int COLOR_PURPLE = Color.rgb(192, 162, 255);

    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final Map<String, JSONObject> permissionCatalog = new HashMap<>();

    private LinearLayout root;
    private LinearLayout content;
    private LinearLayout resultsContainer;
    private TextView statusText;
    private TextView catalogStatus;
    private ProgressBar progressBar;
    private Button scanButton;
    private Button catalogButton;
    private ApkReport latestReport;
    private String catalogStatusMessage = "Using the permission catalog bundled with this app.";

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Window window = getWindow();
        window.setStatusBarColor(COLOR_BG);
        window.setNavigationBarColor(COLOR_BG);
        loadPermissionCatalog();
        buildInterface();
    }

    @SuppressWarnings("deprecation")
    private void buildInterface() {
        root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(COLOR_BG);
        root.setOnApplyWindowInsetsListener((view, insets) -> {
            view.setPadding(insets.getSystemWindowInsetLeft(), insets.getSystemWindowInsetTop(),
                    insets.getSystemWindowInsetRight(), insets.getSystemWindowInsetBottom());
            return insets;
        });

        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setClipToPadding(false);
        content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(dp(20), dp(18), dp(20), dp(34));
        scroll.addView(content, new ScrollView.LayoutParams(
                ScrollView.LayoutParams.MATCH_PARENT, ScrollView.LayoutParams.WRAP_CONTENT));
        root.addView(scroll, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f));
        setContentView(root);

        addHeader();
        addSpace(30);
        addText(content, "MOBILE APK INSPECTOR", 11, COLOR_GREEN, true, 1);
        addSpace(10);
        addText(content, "Review an installed app.", 31, COLOR_TEXT, true, 0);
        addSpace(10);
        addText(content,
                "Choose an app from your phone's app list. Review its declared permissions, package settings and signer metadata here.",
                15, COLOR_MUTED, false, 0);
        addSpace(22);

        scanButton = makeButton("Select an installed app to analyze", COLOR_GREEN, COLOR_BG);
        scanButton.setOnClickListener(view -> openInstalledAppPicker());
        content.addView(scanButton, matchWrap());
        addSpace(8);
        catalogButton = makeButton("Refresh permission catalog online", COLOR_PANEL, COLOR_TEXT);
        catalogButton.setOnClickListener(view -> refreshPermissionCatalogOnline());
        content.addView(catalogButton, matchWrap());
        addSpace(5);
        catalogStatus = addText(content, catalogStatusMessage, 11, COLOR_MUTED, false, 0);
        addSpace(12);
        progressBar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        progressBar.setIndeterminate(true);
        progressBar.setVisibility(View.GONE);
        content.addView(progressBar, matchWrap());
        statusText = addText(content, "", 13, COLOR_MUTED, false, 0);
        statusText.setVisibility(View.GONE);

        addSpace(18);
        LinearLayout privacyNotice = card();
        addText(privacyNotice, "ON-DEVICE ANALYSIS", 11, COLOR_GREEN, true, 1);
        addSpace(6);
        addText(privacyNotice,
                "The selected app's base APK is copied to private temporary storage, inspected locally, then removed. "
                        + "Installed app names and APK contents are never uploaded. The optional HTTPS refresh downloads only "
                        + "the permission catalog from the public project repository.",
                13, COLOR_MUTED, false, 0);
        content.addView(privacyNotice, matchWrap());

        addSpace(18);
        resultsContainer = new LinearLayout(this);
        resultsContainer.setOrientation(LinearLayout.VERTICAL);
        resultsContainer.setVisibility(View.GONE);
        content.addView(resultsContainer, matchWrap());

        addSpace(16);
        LinearLayout limits = card();
        addText(limits, "STATIC ANALYSIS LIMITS", 11, COLOR_AMBER, true, 1);
        addSpace(6);
        addText(limits,
                "Version 1.2 reviews installed package metadata and selected manifest indicators. "
                        + "It does not inspect runtime behavior or prove that an APK is safe. "
                        + "Declared permissions are not proof that access was granted or used. "
                        + "For split apps, the hash covers the base APK only.",
                12, COLOR_MUTED, false, 0);
        content.addView(limits, matchWrap());

        addSpace(20);
        TextView footer = addText(content, "PermissionGuard v1.2  ·  Local scan  ·  Online catalog  ·  MIT License",
                11, COLOR_MUTED, false, 1);
        footer.setGravity(Gravity.CENTER);
    }

    private void addHeader() {
        LinearLayout header = row();
        TextView logo = new TextView(this);
        logo.setText("PG");
        logo.setTextColor(COLOR_GREEN);
        logo.setTextSize(12);
        logo.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        logo.setGravity(Gravity.CENTER);
        logo.setBackground(roundRect(COLOR_PANEL, COLOR_LINE, 10));
        header.addView(logo, new LinearLayout.LayoutParams(dp(38), dp(38)));

        LinearLayout brandText = column();
        TextView name = addText(brandText, "PermissionGuard", 15, COLOR_TEXT, true, 0);
        TextView edition = addText(brandText, "ANDROID  ·  VERSION 1.2", 9, COLOR_MUTED, true, 0);
        edition.setLetterSpacing(0.08f);
        LinearLayout.LayoutParams brandParams = new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        brandParams.leftMargin = dp(11);
        header.addView(brandText, brandParams);

        TextView offline = new TextView(this);
        offline.setText("●  LOCAL SCANS");
        offline.setTextColor(COLOR_GREEN);
        offline.setTextSize(10);
        offline.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        offline.setPadding(dp(10), dp(7), dp(10), dp(7));
        offline.setBackground(roundRect(0x1A4ADEA8, 0x334ADEA8, 30));
        header.addView(offline, wrapWrap());
        content.addView(header, matchWrap());
    }

    private void openInstalledAppPicker() {
        SharedPreferences preferences = getSharedPreferences(APP_LIST_PREFS, MODE_PRIVATE);
        if (!preferences.getBoolean(APP_LIST_CONSENT_KEY, false)) {
            new AlertDialog.Builder(this)
                    .setTitle("Installed app list access")
                    .setMessage("PermissionGuard reads the installed app list so you can choose an app for local analysis. "
                            + "App names, package IDs and APK contents stay on this phone and are never sent online. "
                            + "The optional web connection downloads only the permission catalog.")
                    .setPositiveButton("Continue", (dialog, which) -> {
                        preferences.edit().putBoolean(APP_LIST_CONSENT_KEY, true).apply();
                        loadInstalledAppPicker();
                    })
                    .setNegativeButton("Cancel", null)
                    .show();
            return;
        }
        loadInstalledAppPicker();
    }

    private void loadInstalledAppPicker() {
        scanButton.setEnabled(false);
        scanButton.setText("Loading installed apps...");
        progressBar.setVisibility(View.VISIBLE);
        statusText.setVisibility(View.VISIBLE);
        statusText.setText("Loading apps available in your app list...");
        statusText.setTextColor(COLOR_MUTED);

        executor.execute(() -> {
            try {
                List<InstalledAppChoice> apps = getInstalledApps();
                mainHandler.post(() -> {
                    progressBar.setVisibility(View.GONE);
                    scanButton.setEnabled(true);
                    scanButton.setText("Select an installed app to analyze");
                    statusText.setText("Choose an installed app. Gallery and file folders are not opened.");
                    showInstalledAppDialog(apps);
                });
            } catch (Exception ex) {
                String message = ex.getMessage();
                if (message == null || message.trim().isEmpty()) {
                    message = "Android could not read the installed app list.";
                }
                String finalMessage = message;
                mainHandler.post(() -> showError(finalMessage));
            }
        });
    }

    @SuppressWarnings("deprecation")
    private List<InstalledAppChoice> getInstalledApps() {
        PackageManager packageManager = getPackageManager();
        List<ApplicationInfo> installedApps;
        if (Build.VERSION.SDK_INT >= 33) {
            installedApps = packageManager.getInstalledApplications(
                    PackageManager.ApplicationInfoFlags.of(0));
        } else {
            installedApps = packageManager.getInstalledApplications(0);
        }
        Map<String, InstalledAppChoice> uniqueApps = new LinkedHashMap<>();
        for (ApplicationInfo app : installedApps) {
            if (app.packageName == null || app.packageName.equals(getPackageName())
                    || app.sourceDir == null) {
                continue;
            }
            File source = new File(app.sourceDir);
            if (!source.isFile() || !source.canRead()) continue;

            CharSequence appLabel;
            try {
                appLabel = packageManager.getApplicationLabel(app);
            } catch (RuntimeException ex) {
                appLabel = app.packageName;
            }
            String label = appLabel == null || appLabel.toString().trim().isEmpty()
                    ? app.packageName : appLabel.toString();
            uniqueApps.putIfAbsent(app.packageName, new InstalledAppChoice(app, label));
        }

        List<InstalledAppChoice> choices = new ArrayList<>(uniqueApps.values());
        choices.sort(Comparator.comparing(choice -> choice.label.toLowerCase(Locale.ROOT)));
        return choices;
    }

    private void showInstalledAppDialog(List<InstalledAppChoice> apps) {
        if (apps.isEmpty()) {
            showError("No readable installed apps were found in your app list.");
            return;
        }

        SearchView search = new SearchView(this);
        search.setIconifiedByDefault(false);
        search.setQueryHint("Search installed apps");

        ListView list = new ListView(this);
        InstalledAppAdapter adapter = new InstalledAppAdapter(apps);
        list.setAdapter(adapter);
        TextView empty = new TextView(this);
        empty.setText("No matching apps.");
        empty.setTextColor(COLOR_MUTED);
        empty.setGravity(Gravity.CENTER);
        list.setEmptyView(empty);

        LinearLayout dialogBody = column();
        dialogBody.addView(search, matchWrap());
        dialogBody.addView(list, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(400)));
        dialogBody.addView(empty, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(100)));

        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle("Select an installed app")
                .setView(dialogBody)
                .setNegativeButton("Cancel", null)
                .create();
        list.setOnItemClickListener((parent, view, position, id) -> {
            InstalledAppChoice choice = adapter.getItem(position);
            dialog.dismiss();
            startScanInstalledApp(choice.applicationInfo);
        });
        search.setOnQueryTextListener(new SearchView.OnQueryTextListener() {
            @Override
            public boolean onQueryTextSubmit(String query) {
                adapter.filter(query);
                return true;
            }

            @Override
            public boolean onQueryTextChange(String query) {
                adapter.filter(query);
                return true;
            }
        });
        dialog.show();
    }

    private void startScanInstalledApp(ApplicationInfo app) {
        String appLabel;
        try {
            appLabel = getPackageManager().getApplicationLabel(app).toString();
        } catch (RuntimeException ex) {
            appLabel = app.packageName;
        }
        if (appLabel == null || appLabel.trim().isEmpty()) appLabel = app.packageName;
        String fileName = appLabel.replaceAll("[^A-Za-z0-9._-]", "_") + ".apk";

        latestReport = null;
        resultsContainer.setVisibility(View.GONE);
        progressBar.setVisibility(View.VISIBLE);
        statusText.setVisibility(View.VISIBLE);
        statusText.setText("Reading installed app metadata locally...");
        statusText.setTextColor(COLOR_MUTED);
        scanButton.setEnabled(false);
        scanButton.setText("Analyzing installed app...");

        executor.execute(() -> {
            try {
                ApkReport report = ApkInspector.scanInstalled(getApplicationContext(),
                        app.packageName, app.sourceDir, fileName);
                mainHandler.post(() -> showReport(report));
            } catch (Exception ex) {
                String message = ex.getMessage();
                if (message == null || message.trim().isEmpty()) {
                    message = "Android could not analyze the installed app.";
                }
                String finalMessage = message;
                mainHandler.post(() -> showError(finalMessage));
            }
        });
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQUEST_EXPORT_REPORT && resultCode == RESULT_OK
                && data != null && data.getData() != null) {
            writeReport(data.getData());
        }
    }

    private void showError(String message) {
        progressBar.setVisibility(View.GONE);
        statusText.setVisibility(View.VISIBLE);
        statusText.setText(message);
        statusText.setTextColor(COLOR_AMBER);
        if (latestReport == null) resultsContainer.setVisibility(View.GONE);
        scanButton.setEnabled(true);
        scanButton.setText("Select an installed app to analyze");
    }

    private void showReport(ApkReport report) {
        latestReport = report;
        progressBar.setVisibility(View.GONE);
        statusText.setVisibility(View.VISIBLE);
        statusText.setText("Analysis complete. The temporary APK copy was removed.");
        statusText.setTextColor(COLOR_GREEN);
        scanButton.setEnabled(true);
        scanButton.setText("Select another installed app");
        resultsContainer.removeAllViews();
        resultsContainer.setVisibility(View.VISIBLE);

        addSectionLabel(resultsContainer, "ANALYSIS RESULT");
        addSpace(resultsContainer, 9);
        resultsContainer.addView(buildSummaryCard(report), matchWrap());

        addSpace(resultsContainer, 13);
        resultsContainer.addView(buildDetailsCard(report), matchWrap());

        addSpace(resultsContainer, 13);
        resultsContainer.addView(buildPermissionsCard(report), matchWrap());

        addSpace(resultsContainer, 13);
        resultsContainer.addView(buildFindingsCard(report), matchWrap());

        addSpace(resultsContainer, 13);
        resultsContainer.addView(buildComponentsCard(report), matchWrap());

        addSpace(resultsContainer, 13);
        Button export = makeButton("Export JSON report", COLOR_PANEL, COLOR_TEXT);
        export.setOnClickListener(view -> beginExport());
        resultsContainer.addView(export, matchWrap());
    }

    private LinearLayout buildSummaryCard(ApkReport report) {
        LinearLayout box = card();
        LinearLayout row = row();
        LinearLayout names = column();
        addText(names, report.appLabel, 20, COLOR_TEXT, true, 0);
        TextView packageName = addText(names, report.packageName, 12, COLOR_MUTED, false, 0);
        packageName.setTextIsSelectable(true);
        row.addView(names, new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        TextView score = new TextView(this);
        score.setText(report.riskLevel.toUpperCase(Locale.ROOT) + "\n" + report.riskScore + "/100");
        score.setTextColor(riskColor(report.riskLevel));
        score.setTextSize(12);
        score.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        score.setGravity(Gravity.CENTER);
        score.setPadding(dp(12), dp(9), dp(12), dp(9));
        score.setBackground(roundRect(withAlpha(riskColor(report.riskLevel), 35),
                withAlpha(riskColor(report.riskLevel), 90), 12));
        row.addView(score, wrapWrap());
        box.addView(row, matchWrap());
        addSpace(box, 14);
        addText(box,
                report.permissions.size() + " declared permission(s)  ·  "
                        + report.findings.size() + " static indicator(s)",
                12, COLOR_MUTED, false, 0);
        addSpace(box, 10);
        addText(box,
                "The risk score is a capped rule-based indicator, not a probability of malware.",
                12, COLOR_MUTED, false, 0);
        addSpace(box, 9);
        addText(box, "Score basis: permissions " + report.permissionPoints + "/35  ·  combinations "
                        + report.privacyPoints + "/20  ·  configuration " + report.securityPoints + "/45",
                10, COLOR_MUTED, false, 0);
        return box;
    }

    private LinearLayout buildDetailsCard(ApkReport report) {
        LinearLayout box = card();
        addSectionLabel(box, "PACKAGE DETAILS");
        addSpace(box, 10);
        addInfoRow(box, "Source", report.analysisSource);
        addInfoRow(box, "App", report.fileName);
        addInfoRow(box, "Base APK", formatBytes(report.fileSize));
        addInfoRow(box, "Version", report.versionName + "  (code " + report.versionCode + ")");
        addInfoRow(box, "SDK range", sdkLabel(report.minSdk) + "  →  target " + sdkLabel(report.targetSdk));
        addInfoRow(box, "Debuggable", report.debuggable ? "Yes" : "No");
        addInfoRow(box, "Backup flag", report.allowBackup ? "Enabled" : "Disabled");
        addInfoRow(box, "Cleartext flag", report.cleartextTraffic
                ? "Package metadata permits it" : "Not flagged by package metadata");
        addSpace(box, 5);
        addText(box, "FILE SHA-256 · " + report.hashScope, 10, COLOR_MUTED, true, 0);
        TextView hash = addText(box, report.sha256, 11, COLOR_BLUE, false, 0);
        hash.setTypeface(Typeface.MONOSPACE);
        hash.setTextIsSelectable(true);
        addSpace(box, 8);
        addText(box, "SIGNER CERTIFICATE SHA-256  ·  metadata only", 10, COLOR_MUTED, true, 0);
        TextView signer = addText(box,
                report.signerSha256 == null ? "Unavailable" : report.signerSha256,
                11, COLOR_BLUE, false, 0);
        signer.setTypeface(Typeface.MONOSPACE);
        signer.setTextIsSelectable(true);
        return box;
    }

    private LinearLayout buildPermissionsCard(ApkReport report) {
        LinearLayout box = card();
        addSectionLabel(box, "DECLARED PERMISSIONS");
        addSpace(box, 5);
        addText(box, "Declarations do not show whether access was granted or used.",
                12, COLOR_MUTED, false, 0);
        addSpace(box, 10);
        if (report.permissions.isEmpty()) {
            addText(box, "No requested permissions were returned by the package parser.",
                    13, COLOR_MUTED, false, 0);
            return box;
        }

        int displayLimit = Math.min(60, report.permissions.size());
        for (int i = 0; i < displayLimit; i++) {
            String permission = report.permissions.get(i);
            addPermissionRow(box, permission);
            if (i + 1 < displayLimit) addDivider(box);
        }
        if (report.permissions.size() > displayLimit) {
            addSpace(box, 9);
            addText(box, (report.permissions.size() - displayLimit)
                    + " additional declaration(s) are included in the exported report.",
                    12, COLOR_MUTED, false, 0);
        }
        return box;
    }

    private void addPermissionRow(LinearLayout parent, String permission) {
        JSONObject catalog = permissionCatalog.get(permission);
        String title = catalog == null ? "Unknown / custom permission"
                : catalog.optString("title", "Android permission");
        String category = catalog == null ? "Unclassified"
                : catalog.optString("category", "Unclassified");
        String description = catalog == null
                ? "No description is available in this application's permission catalog."
                : catalog.optString("description", "No description supplied.");
        int weight = ApkInspector.permissionWeight(permission);

        LinearLayout row = column();
        LinearLayout titleRow = row();
        TextView titleView = addText(titleRow, title, 13, COLOR_TEXT, true, 0);
        LinearLayout.LayoutParams titleParams = (LinearLayout.LayoutParams) titleView.getLayoutParams();
        titleParams.width = 0;
        titleParams.weight = 1f;
        titleView.setLayoutParams(titleParams);
        TextView level = new TextView(this);
        level.setText(weight >= 8 ? "HIGHER IMPACT" : weight >= 4 ? "REVIEW" : "DECLARED");
        level.setTextColor(weight >= 8 ? COLOR_AMBER : weight >= 4 ? COLOR_BLUE : COLOR_MUTED);
        level.setTextSize(8);
        level.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        titleRow.addView(level, wrapWrap());
        row.addView(titleRow, matchWrap());
        TextView name = addText(row, permission, 10, COLOR_BLUE, false, 0);
        name.setTypeface(Typeface.MONOSPACE);
        TextView detail = addText(row, category + "  ·  " + description, 11, COLOR_MUTED, false, 0);
        LinearLayout.LayoutParams detailParams = (LinearLayout.LayoutParams) detail.getLayoutParams();
        detailParams.topMargin = dp(4);
        detail.setLayoutParams(detailParams);
        LinearLayout.LayoutParams params = matchWrap();
        params.topMargin = dp(8);
        parent.addView(row, params);
    }

    private LinearLayout buildFindingsCard(ApkReport report) {
        LinearLayout box = card();
        addSectionLabel(box, "STATIC SECURITY INDICATORS");
        addSpace(box, 8);
        if (report.findings.isEmpty()) {
            addText(box,
                    "No indicators matched the mobile v1.2 rules. This is not a safety guarantee.",
                    12, COLOR_MUTED, false, 0);
            return box;
        }
        for (int i = 0; i < report.findings.size(); i++) {
            ApkReport.Finding finding = report.findings.get(i);
            TextView title = addText(box, finding.severity.toUpperCase(Locale.ROOT)
                    + "  ·  " + finding.title, 13, severityColor(finding.severity), true, 0);
            addSpace(box, 4);
            addText(box, finding.evidence, 12, COLOR_MUTED, false, 0);
            addSpace(box, 4);
            addText(box, "Review: " + finding.recommendation, 12, COLOR_TEXT, false, 0);
            if (i + 1 < report.findings.size()) {
                addSpace(box, 10);
                addDivider(box);
                addSpace(box, 6);
            }
        }
        return box;
    }

    private LinearLayout buildComponentsCard(ApkReport report) {
        LinearLayout box = card();
        addSectionLabel(box, "COMPONENTS");
        int exported = 0;
        for (ApkReport.Component component : report.components) {
            if (component.exported) exported++;
        }
        addSpace(box, 6);
        addText(box, report.components.size() + " component(s) parsed  ·  "
                        + exported + " exported",
                12, COLOR_MUTED, false, 0);
        addSpace(box, 8);
        if (exported == 0) {
            addText(box, "No exported components were returned by the package parser.",
                    12, COLOR_MUTED, false, 0);
            return box;
        }
        int shown = 0;
        for (ApkReport.Component component : report.components) {
            if (!component.exported) continue;
            if (shown++ >= 25) break;
            String guard = component.permissionProtected ? "permission declared" : "no permission declared";
            addText(box, component.type + "  ·  " + component.name, 11, COLOR_TEXT, false, 0);
            addText(box, guard, 10,
                    component.permissionProtected ? COLOR_GREEN : COLOR_AMBER, false, 0);
            addSpace(box, 6);
        }
        if (exported > 25) {
            addText(box, (exported - 25) + " more exported component(s) in the JSON report.",
                    11, COLOR_MUTED, false, 0);
        }
        return box;
    }

    private void beginExport() {
        if (latestReport == null) return;
        String base = latestReport.fileName.replaceAll("(?i)\\.apk$", "");
        base = base.replaceAll("[^A-Za-z0-9._-]", "_");
        Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("application/json");
        intent.putExtra(Intent.EXTRA_TITLE, base + "_PermissionGuard_v1.2.json");
        startActivityForResult(intent, REQUEST_EXPORT_REPORT);
    }

    private void writeReport(Uri target) {
        if (latestReport == null) return;
        try (OutputStream output = getContentResolver().openOutputStream(target, "w")) {
            if (output == null) throw new IllegalStateException("Could not open the destination.");
            byte[] bytes = buildJsonReport(latestReport).toString(2).getBytes("UTF-8");
            output.write(bytes);
            Toast.makeText(this, "JSON report saved.", Toast.LENGTH_LONG).show();
        } catch (Exception ex) {
            Toast.makeText(this, "Could not save the report.", Toast.LENGTH_LONG).show();
        }
    }

    private JSONObject buildJsonReport(ApkReport report) throws JSONException {
        JSONObject json = new JSONObject();
        json.put("product", "PermissionGuard Android");
        json.put("version", "1.2");
        json.put("analysisType", "static package metadata");
        json.put("generatedAtUtc", utcNow());
        json.put("analysisSource", report.analysisSource);
        json.put("fileName", report.fileName);
        json.put("fileSizeBytes", report.fileSize);
        json.put("fileSha256", report.sha256);
        json.put("fileSha256Scope", report.hashScope);
        json.put("applicationLabel", report.appLabel);
        json.put("packageName", report.packageName);
        json.put("versionName", report.versionName);
        json.put("versionCode", report.versionCode);
        json.put("minimumSdk", report.minSdk);
        json.put("targetSdk", report.targetSdk);
        json.put("debuggable", report.debuggable);
        json.put("allowBackup", report.allowBackup);
        json.put("cleartextTrafficFlagSet", report.cleartextTraffic);
        json.put("signerCertificateSha256Metadata", report.signerSha256);
        json.put("riskScore", report.riskScore);
        json.put("riskLevel", report.riskLevel);
        JSONObject scoreBreakdown = new JSONObject();
        scoreBreakdown.put("permissionExposurePoints", report.permissionPoints);
        scoreBreakdown.put("permissionCombinationPoints", report.privacyPoints);
        scoreBreakdown.put("securityConfigurationPoints", report.securityPoints);
        scoreBreakdown.put("securityConfigurationCap", 45);
        json.put("scoreBreakdown", scoreBreakdown);

        JSONArray permissions = new JSONArray();
        for (String permission : report.permissions) {
            JSONObject item = new JSONObject();
            JSONObject catalog = permissionCatalog.get(permission);
            item.put("name", permission);
            item.put("title", catalog == null ? "Unknown / custom permission"
                    : catalog.optString("title", "Android permission"));
            item.put("category", catalog == null ? "Unclassified"
                    : catalog.optString("category", "Unclassified"));
            item.put("description", catalog == null
                    ? "No description is available in the permission catalog."
                    : catalog.optString("description", "No description supplied."));
            item.put("ruleWeight", ApkInspector.permissionWeight(permission));
            item.put("declaredOnly", true);
            permissions.put(item);
        }
        json.put("declaredPermissions", permissions);

        JSONArray components = new JSONArray();
        for (ApkReport.Component component : report.components) {
            JSONObject item = new JSONObject();
            item.put("type", component.type);
            item.put("name", component.name);
            item.put("exported", component.exported);
            item.put("componentPermissionDeclared", component.permissionProtected);
            components.put(item);
        }
        json.put("components", components);

        JSONArray findings = new JSONArray();
        for (ApkReport.Finding finding : report.findings) {
            JSONObject item = new JSONObject();
            item.put("title", finding.title);
            item.put("severity", finding.severity);
            item.put("evidence", finding.evidence);
            item.put("recommendation", finding.recommendation);
            item.put("scorePoints", finding.points);
            findings.put(item);
        }
        json.put("findings", findings);

        JSONArray limitations = new JSONArray();
        limitations.put("Static metadata review only; target code is not installed or executed.");
        if ("Installed application".equals(report.analysisSource)) {
            limitations.put("Installed app metadata comes from Android's package manager; the file size and SHA-256 cover the base APK only, not split APKs.");
        }
        limitations.put("No dynamic analysis, malware verdict, or cryptographic signature verification.");
        limitations.put("Declared permissions do not establish grant status or runtime use.");
        limitations.put("Cleartext behavior can also depend on target SDK and network security configuration.");
        json.put("limitations", limitations);
        return json;
    }

    private void loadPermissionCatalog() {
        try (InputStream input = openFileInput(CATALOG_CACHE_NAME)) {
            JSONArray cached = validateCatalog(readCatalogText(input));
            int count = applyPermissionCatalog(cached);
            catalogStatusMessage = "Using saved online catalog (" + count + " permissions).";
            return;
        } catch (Exception ignored) {
            // Missing or invalid cache falls back to the bundled catalog.
        }

        try (InputStream input = getAssets().open("permission_catalog.json")) {
            int count = applyPermissionCatalog(validateCatalog(readCatalogText(input)));
            catalogStatusMessage = "Using bundled catalog (" + count + " permissions).";
        } catch (Exception ignored) {
            catalogStatusMessage = "Catalog unavailable; unknown permissions will be labeled.";
        }
    }

    private void refreshPermissionCatalogOnline() {
        catalogButton.setEnabled(false);
        catalogButton.setText("Refreshing catalog...");
        catalogStatus.setText("Connecting over HTTPS. APK files are not sent.");

        executor.execute(() -> {
            try {
                String json = fetchOnlineCatalog();
                JSONArray entries = validateCatalog(json);
                String cacheMessage;
                try {
                    writeCatalogCache(json);
                    cacheMessage = "saved on this device.";
                } catch (IOException cacheError) {
                    cacheMessage = "available for this session; local cache could not be saved.";
                }
                final String persistenceMessage = cacheMessage;
                mainHandler.post(() -> {
                    int count = applyPermissionCatalog(entries);
                    catalogStatus.setText("Updated from the public project repository; " + count
                            + " permissions " + persistenceMessage);
                    catalogButton.setEnabled(true);
                    catalogButton.setText("Refresh permission catalog online");
                });
            } catch (Exception ex) {
                String detail = ex.getMessage();
                if (detail == null || detail.trim().isEmpty()) detail = "Connection unavailable.";
                final String message = detail;
                mainHandler.post(() -> {
                    catalogStatus.setText("Update failed; the current local catalog is still in use. "
                            + message);
                    catalogButton.setEnabled(true);
                    catalogButton.setText("Refresh permission catalog online");
                });
            }
        });
    }

    private String fetchOnlineCatalog() throws IOException, JSONException {
        URL url = new URL(CATALOG_URL);
        if (!"https".equalsIgnoreCase(url.getProtocol())
                || !"raw.githubusercontent.com".equalsIgnoreCase(url.getHost())) {
            throw new IOException("Catalog URL must use the approved HTTPS host.");
        }

        HttpURLConnection connection = (HttpURLConnection) url.openConnection();
        connection.setConnectTimeout(10000);
        connection.setReadTimeout(10000);
        connection.setInstanceFollowRedirects(false);
        connection.setRequestMethod("GET");
        connection.setRequestProperty("Accept", "application/json");
        connection.setRequestProperty("User-Agent", "PermissionGuard-Android/1.1");
        try {
            int responseCode = connection.getResponseCode();
            URL finalUrl = connection.getURL();
            if (!"https".equalsIgnoreCase(finalUrl.getProtocol())
                    || !"raw.githubusercontent.com".equalsIgnoreCase(finalUrl.getHost())) {
                throw new IOException("Catalog redirect left the approved HTTPS host.");
            }
            if (responseCode != HttpURLConnection.HTTP_OK) {
                throw new IOException("Catalog server returned HTTP " + responseCode + ".");
            }
            long length = connection.getContentLengthLong();
            if (length > MAX_CATALOG_SIZE_BYTES) {
                throw new IOException("Permission catalog is larger than the allowed size.");
            }
            try (InputStream input = connection.getInputStream()) {
                return readCatalogText(input);
            }
        } finally {
            connection.disconnect();
        }
    }

    private String readCatalogText(InputStream input) throws IOException {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int total = 0;
        int count;
        while ((count = input.read(buffer)) != -1) {
            total += count;
            if (total > MAX_CATALOG_SIZE_BYTES) {
                throw new IOException("Permission catalog is larger than the allowed size.");
            }
            output.write(buffer, 0, count);
        }
        return new String(output.toByteArray(), StandardCharsets.UTF_8);
    }

    private JSONArray validateCatalog(String json) throws JSONException {
        JSONArray entries = new JSONArray(json);
        if (entries.length() == 0 || entries.length() > 10000) {
            throw new JSONException("Permission catalog has an invalid entry count.");
        }
        for (int i = 0; i < entries.length(); i++) {
            JSONObject entry = entries.optJSONObject(i);
            String name = entry == null ? "" : entry.optString("name", "").trim();
            if (name.isEmpty() || name.length() > 256) {
                throw new JSONException("Permission catalog contains an invalid entry.");
            }
        }
        return entries;
    }

    private int applyPermissionCatalog(JSONArray entries) {
        Map<String, JSONObject> updated = new HashMap<>();
        for (int i = 0; i < entries.length(); i++) {
            JSONObject entry = entries.optJSONObject(i);
            if (entry == null) continue;
            String name = entry.optString("name", "").trim();
            if (!name.isEmpty()) updated.put(name, entry);
        }
        permissionCatalog.clear();
        permissionCatalog.putAll(updated);
        return permissionCatalog.size();
    }

    private void writeCatalogCache(String json) throws IOException {
        try (FileOutputStream output = openFileOutput(CATALOG_CACHE_NAME, MODE_PRIVATE)) {
            output.write(json.getBytes(StandardCharsets.UTF_8));
            output.flush();
            output.getFD().sync();
        }
    }

    private static final class InstalledAppChoice {
        final ApplicationInfo applicationInfo;
        final String label;

        InstalledAppChoice(ApplicationInfo applicationInfo, String label) {
            this.applicationInfo = applicationInfo;
            this.label = label;
        }
    }

    private final class InstalledAppAdapter extends BaseAdapter {
        private final List<InstalledAppChoice> allApps;
        private final List<InstalledAppChoice> visibleApps = new ArrayList<>();

        InstalledAppAdapter(List<InstalledAppChoice> apps) {
            allApps = new ArrayList<>(apps);
            visibleApps.addAll(apps);
        }

        void filter(String query) {
            String needle = query == null ? "" : query.trim().toLowerCase(Locale.ROOT);
            visibleApps.clear();
            for (InstalledAppChoice choice : allApps) {
                if (needle.isEmpty()
                        || choice.label.toLowerCase(Locale.ROOT).contains(needle)
                        || choice.applicationInfo.packageName.toLowerCase(Locale.ROOT).contains(needle)) {
                    visibleApps.add(choice);
                }
            }
            notifyDataSetChanged();
        }

        @Override
        public int getCount() {
            return visibleApps.size();
        }

        @Override
        public InstalledAppChoice getItem(int position) {
            return visibleApps.get(position);
        }

        @Override
        public long getItemId(int position) {
            return getItem(position).applicationInfo.packageName.hashCode();
        }

        @Override
        public View getView(int position, View convertView, android.view.ViewGroup parent) {
            InstalledAppChoice choice = getItem(position);
            LinearLayout item = row();
            item.setPadding(dp(14), dp(8), dp(14), dp(8));

            ImageView icon = new ImageView(MainActivity.this);
            try {
                icon.setImageDrawable(getPackageManager().getApplicationIcon(choice.applicationInfo));
            } catch (RuntimeException ex) {
                Drawable fallback = getDrawable(android.R.drawable.sym_def_app_icon);
                icon.setImageDrawable(fallback);
            }
            LinearLayout.LayoutParams iconParams = new LinearLayout.LayoutParams(dp(40), dp(40));
            iconParams.rightMargin = dp(12);
            item.addView(icon, iconParams);

            LinearLayout labels = column();
            TextView title = addText(labels, choice.label, 14, COLOR_TEXT, true, 2);
            title.setMaxLines(1);
            TextView packageName = addText(labels, choice.applicationInfo.packageName,
                    10, COLOR_MUTED, false, 0);
            packageName.setMaxLines(1);
            item.addView(labels, new LinearLayout.LayoutParams(0,
                    LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
            return item;
        }
    }

    private LinearLayout card() {
        LinearLayout box = column();
        box.setPadding(dp(16), dp(15), dp(16), dp(15));
        box.setBackground(roundRect(COLOR_CARD, COLOR_LINE, 14));
        return box;
    }

    private LinearLayout column() {
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        return layout;
    }

    private LinearLayout row() {
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.HORIZONTAL);
        layout.setGravity(Gravity.CENTER_VERTICAL);
        return layout;
    }

    private TextView addText(LinearLayout parent, String value, int size, int color,
                             boolean bold, int bottomMarginDp) {
        TextView view = new TextView(this);
        view.setText(value);
        view.setTextSize(size);
        view.setTextColor(color);
        if (bold) view.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        view.setLineSpacing(dp(2), 1f);
        LinearLayout.LayoutParams params = matchWrap();
        if (bottomMarginDp > 0) params.bottomMargin = dp(bottomMarginDp);
        parent.addView(view, params);
        return view;
    }

    private void addSectionLabel(LinearLayout parent, String value) {
        TextView label = addText(parent, value, 10, COLOR_GREEN, true, 0);
        label.setLetterSpacing(0.1f);
    }

    private void addInfoRow(LinearLayout parent, String label, String value) {
        LinearLayout row = row();
        TextView left = new TextView(this);
        left.setText(label);
        left.setTextSize(12);
        left.setTextColor(COLOR_MUTED);
        row.addView(left, new LinearLayout.LayoutParams(dp(92),
                LinearLayout.LayoutParams.WRAP_CONTENT));
        TextView right = new TextView(this);
        right.setText(value);
        right.setTextSize(12);
        right.setTextColor(COLOR_TEXT);
        right.setGravity(Gravity.RIGHT);
        right.setTextIsSelectable(true);
        row.addView(right, new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        LinearLayout.LayoutParams params = matchWrap();
        params.topMargin = dp(7);
        parent.addView(row, params);
    }

    private void addDivider(LinearLayout parent) {
        View line = new View(this);
        line.setBackgroundColor(COLOR_LINE);
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(1));
        params.topMargin = dp(8);
        params.bottomMargin = dp(2);
        parent.addView(line, params);
    }

    private void addSpace(int heightDp) {
        addSpace(content, heightDp);
    }

    private void addSpace(LinearLayout parent, int heightDp) {
        View spacer = new View(this);
        parent.addView(spacer, new LinearLayout.LayoutParams(1, dp(heightDp)));
    }

    private Button makeButton(String label, int background, int textColor) {
        Button button = new Button(this);
        button.setText(label);
        button.setAllCaps(false);
        button.setTextSize(14);
        button.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        button.setTextColor(textColor);
        button.setMinHeight(dp(50));
        button.setPadding(dp(14), dp(8), dp(14), dp(8));
        button.setBackground(roundRect(background, background == COLOR_GREEN
                ? COLOR_GREEN : COLOR_LINE, 10));
        return button;
    }

    private GradientDrawable roundRect(int fill, int stroke, int radiusDp) {
        GradientDrawable drawable = new GradientDrawable();
        drawable.setColor(fill);
        drawable.setCornerRadius(dp(radiusDp));
        if (stroke != 0) drawable.setStroke(dp(1), stroke);
        return drawable;
    }

    private LinearLayout.LayoutParams matchWrap() {
        return new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
    }

    private LinearLayout.LayoutParams wrapWrap() {
        return new LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
    }

    private int dp(float value) {
        return (int) (value * getResources().getDisplayMetrics().density + 0.5f);
    }

    private int riskColor(String level) {
        if ("Critical".equals(level) || "High".equals(level)) return COLOR_RED;
        if ("Moderate".equals(level)) return COLOR_AMBER;
        return COLOR_GREEN;
    }

    private int severityColor(String severity) {
        if ("High".equals(severity)) return COLOR_RED;
        if ("Medium".equals(severity)) return COLOR_AMBER;
        return COLOR_BLUE;
    }

    private int withAlpha(int color, int alpha) {
        return Color.argb(alpha, Color.red(color), Color.green(color), Color.blue(color));
    }

    private String sdkLabel(int sdk) {
        return sdk > 0 ? "API " + sdk : "Unknown";
    }

    private String formatBytes(long bytes) {
        if (bytes < 1024) return bytes + " B";
        if (bytes < 1024 * 1024) return String.format(Locale.ROOT, "%.1f KB", bytes / 1024.0);
        return String.format(Locale.ROOT, "%.1f MB", bytes / (1024.0 * 1024.0));
    }

    private String utcNow() {
        SimpleDateFormat format = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US);
        format.setTimeZone(TimeZone.getTimeZone("UTC"));
        return format.format(new Date());
    }

    @Override
    protected void onDestroy() {
        executor.shutdownNow();
        super.onDestroy();
    }
}
