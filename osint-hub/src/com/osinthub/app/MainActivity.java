package com.osinthub.app;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.Uri;
import android.os.Bundle;
import android.webkit.JavascriptInterface;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class MainActivity extends Activity {
    private WebView webView;
    private final ExecutorService bgExec = Executors.newCachedThreadPool();
    private String pendingSharedText = null;
    private boolean pageLoaded = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().setStatusBarColor(0xFF09090B);
        getWindow().setNavigationBarColor(0xFF09090B);

        webView = new WebView(this);
        webView.setBackgroundColor(0xFF09090B);
        WebSettings ws = webView.getSettings();
        ws.setJavaScriptEnabled(true);
        ws.setDomStorageEnabled(true);
        ws.setAllowFileAccess(true);

        webView.addJavascriptInterface(new Bridge(), "OsintBridge");
        webView.setWebViewClient(new WebViewClient() {
            @Override
            public void onPageFinished(WebView view, String url) {
                pageLoaded = true;
                if (pendingSharedText != null) {
                    deliverSharedText(pendingSharedText);
                    pendingSharedText = null;
                }
            }
        });

        handleIntent(getIntent());
        webView.loadUrl("file:///android_asset/index.html");
        setContentView(webView);
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        handleIntent(intent);
    }

    private void handleIntent(Intent intent) {
        if (intent != null && Intent.ACTION_SEND.equals(intent.getAction())) {
            String shared = intent.getStringExtra(Intent.EXTRA_TEXT);
            if (shared != null && !shared.trim().isEmpty()) {
                if (pageLoaded) deliverSharedText(shared.trim());
                else pendingSharedText = shared.trim();
            }
        }
    }

    private void deliverSharedText(String text) {
        String quoted = JSONObject.quote(text);
        runOnUiThread(() -> webView.evaluateJavascript("window.onSharedInput(" + quoted + ");", null));
    }

    private class Bridge {
        @JavascriptInterface
        public void scan(String jsonPayload) {
            bgExec.submit(() -> {
                String outJson;
                try {
                    JSONObject req = new JSONObject(jsonPayload);
                    JSONArray arr = req.getJSONArray("targets");
                    boolean pivot = req.optBoolean("pivot", true);
                    boolean useTor = req.optBoolean("tor", false);
                    List<String> targets = new ArrayList<>();
                    for (int i = 0; i < arr.length(); i++) {
                        targets.add(arr.getString(i));
                    }
                    JSONObject apiKeys = new JSONObject(getApiKeys());
                    JSONArray results = OsintEngine.runInvestigation(targets, pivot, useTor, apiKeys);
                    String md = OsintEngine.toMarkdown(results);
                    JSONObject resp = new JSONObject();
                    resp.put("results", results);
                    resp.put("markdown", md);
                    outJson = resp.toString();
                } catch (Exception e) {
                    try {
                        JSONObject err = new JSONObject();
                        err.put("error", e.toString());
                        outJson = err.toString();
                    } catch (Exception ignored) {
                        outJson = "{\"error\":\"scan failed\"}";
                    }
                }
                final String finalJs = "window.onScanResult(" + JSONObject.quote(outJson) + ");";
                runOnUiThread(() -> webView.evaluateJavascript(finalJs, null));
            });
        }

        @JavascriptInterface
        public void audit(String jsonPayload) {
            bgExec.submit(() -> {
                String outJson;
                try {
                    JSONObject req = new JSONObject(jsonPayload);
                    String target = req.getString("target");
                    boolean useTor = req.optBoolean("tor", false);
                    boolean doPorts = req.optBoolean("ports", false);
                    boolean doSubs = req.optBoolean("subs", false);
                    JSONObject res = OsintEngine.runSecurityAudit(target, useTor, doPorts, doSubs);
                    outJson = res.toString();
                } catch (Exception e) {
                    try {
                        JSONObject err = new JSONObject();
                        err.put("error", e.toString());
                        outJson = err.toString();
                    } catch (Exception ignored) {
                        outJson = "{\"error\":\"audit failed\"}";
                    }
                }
                final String finalJs = "window.onAuditResult(" + JSONObject.quote(outJson) + ");";
                runOnUiThread(() -> webView.evaluateJavascript(finalJs, null));
            });
        }

        @JavascriptInterface
        public void analyzeAi(String reportText) {
            bgExec.submit(() -> {
                String outJson;
                try {
                    JSONObject keys = new JSONObject(getApiKeys());
                    String ep = keys.optString("llm_url", "");
                    JSONObject res = OsintEngine.runAiAnalysis(reportText, ep);
                    outJson = res.toString();
                } catch (Exception e) {
                    outJson = "{\"mode\":\"error\",\"analysis\":\"Ошибка AI-анализа\"}";
                }
                final String finalJs = "window.onAiResult(" + JSONObject.quote(outJson) + ");";
                runOnUiThread(() -> webView.evaluateJavascript(finalJs, null));
            });
        }

        @JavascriptInterface
        public void sendToPocketPal(String promptText) {
            runOnUiThread(() -> {
                try {
                    ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                    if (cm != null) cm.setPrimaryClip(ClipData.newPlainText("OSINT AI Prompt", promptText));
                    Toast.makeText(MainActivity.this, "Промпт скопирован! Вставь в PocketPal AI", Toast.LENGTH_LONG).show();
                    Intent launch = getPackageManager().getLaunchIntentForPackage("com.pocketpalai");
                    if (launch == null) {
                        for (android.content.pm.ApplicationInfo ai : getPackageManager().getInstalledApplications(0)) {
                            if (ai.packageName.toLowerCase(Locale.US).contains("pocketpal")) {
                                launch = getPackageManager().getLaunchIntentForPackage(ai.packageName);
                                break;
                            }
                        }
                    }
                    if (launch != null) {
                        launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                        startActivity(launch);
                    }
                } catch (Exception ignored) {}
            });
        }

        @JavascriptInterface
        public void openUrl(String url) {
            runOnUiThread(() -> {
                try {
                    Intent i = new Intent(Intent.ACTION_VIEW, Uri.parse(url));
                    startActivity(i);
                } catch (Exception e) {
                    Toast.makeText(MainActivity.this, "Cannot open URL", Toast.LENGTH_SHORT).show();
                }
            });
        }

        @JavascriptInterface
        public void copyText(String text) {
            runOnUiThread(() -> {
                ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                if (cm != null) {
                    cm.setPrimaryClip(ClipData.newPlainText("OSINT Report", text));
                    Toast.makeText(MainActivity.this, "Markdown скопирован", Toast.LENGTH_SHORT).show();
                }
            });
        }

        @JavascriptInterface
        public String getApiKeys() {
            SharedPreferences sp = getSharedPreferences("osint_keys", MODE_PRIVATE);
            return sp.getString("keys_json", "{}");
        }

        @JavascriptInterface
        public void saveApiKeys(String json) {
            SharedPreferences sp = getSharedPreferences("osint_keys", MODE_PRIVATE);
            sp.edit().putString("keys_json", json).apply();
            runOnUiThread(() -> Toast.makeText(MainActivity.this, "API ключи сохранены", Toast.LENGTH_SHORT).show());
        }

        @JavascriptInterface
        public String saveReport(String label, String content) {
            try {
                File dir = new File(getExternalFilesDir(null), "reports");
                if (!dir.exists()) dir.mkdirs();
                String safe = label.replaceAll("[^A-Za-z0-9._-]+", "_");
                if (safe.length() > 36) safe = safe.substring(0, 36);
                if (safe.isEmpty()) safe = "case";
                String ts = new SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(new Date());
                File f = new File(dir, ts + "_" + safe + ".md");
                try (FileOutputStream fos = new FileOutputStream(f)) {
                    fos.write(content.getBytes(StandardCharsets.UTF_8));
                }
                return f.getAbsolutePath();
            } catch (Exception e) {
                return "Ошибка: " + e.getMessage();
            }
        }
    }
}
