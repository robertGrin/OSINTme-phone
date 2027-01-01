package com.glasshome.launcher;

import android.app.Activity;
import android.app.WallpaperManager;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Canvas;
import android.graphics.drawable.Drawable;
import android.hardware.camera2.CameraCharacteristics;
import android.hardware.camera2.CameraManager;
import android.media.AudioManager;
import android.net.ConnectivityManager;
import android.net.NetworkInfo;
import android.os.BatteryManager;
import android.os.Bundle;
import android.provider.Settings;
import android.util.Base64;
import android.view.View;
import android.view.Window;
import android.view.WindowManager;
import android.webkit.JavascriptInterface;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;

public class MainActivity extends Activity {
    private WebView webView;
    private String cachedAppsJson = null;
    private boolean torchOn = false;
    private String torchCameraId = null;

    private static final List<String> PRIORITY = Arrays.asList(
        "com.osinthub.app",
        "org.mozilla.fennec_fdroid",
        "su.happ.proxyutility",
        "com.termux",
        "com.android.camera2",
        "com.google.android.dialer",
        "com.google.android.apps.messaging",
        "com.android.settings",
        "org.torproject.android",
        "com.emanuelef.remote_capture",
        "com.vrem.wifianalyzer",
        "app.organicmaps",
        "net.gsantner.markor",
        "com.beemdevelopment.aegis",
        "net.typeblog.shelter",
        "eu.faircode.netguard",
        "com.trianguloy.urlchecker",
        "com.jarsilio.android.scrambledeggsif",
        "info.zamojski.soft.towercollector",
        "org.fdroid.fdroid",
        "com.google.android.calculator",
        "com.google.android.deskclock",
        "com.google.android.documentsui"
    );

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Window w = getWindow();
        w.addFlags(WindowManager.LayoutParams.FLAG_DRAWS_SYSTEM_BAR_BACKGROUNDS);
        w.setStatusBarColor(0x00000000);
        w.setNavigationBarColor(0x00000000);
        w.getDecorView().setSystemUiVisibility(
            View.SYSTEM_UI_FLAG_LAYOUT_STABLE | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN | View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION
        );

        initTorch();

        webView = new WebView(this);
        webView.setBackgroundColor(0xFF05070C);
        webView.setLayerType(View.LAYER_TYPE_HARDWARE, null);
        webView.setOverScrollMode(View.OVER_SCROLL_NEVER);
        WebSettings ws = webView.getSettings();
        ws.setJavaScriptEnabled(true);
        ws.setDomStorageEnabled(true);
        ws.setAllowFileAccess(true);

        webView.addJavascriptInterface(new Bridge(), "GlassBridge");
        webView.setWebViewClient(new WebViewClient());
        webView.loadUrl("file:///android_asset/home.html");
        setContentView(webView);
        applySystemWallpaper();
    }

    private void initTorch() {
        try {
            CameraManager cm = (CameraManager) getSystemService(Context.CAMERA_SERVICE);
            if (cm != null) {
                for (String id : cm.getCameraIdList()) {
                    Boolean hasFlash = cm.getCameraCharacteristics(id).get(CameraCharacteristics.FLASH_INFO_AVAILABLE);
                    if (Boolean.TRUE.equals(hasFlash)) {
                        torchCameraId = id;
                        break;
                    }
                }
            }
        } catch (Exception ignored) {}
    }

    private void applySystemWallpaper() {
        new Thread(() -> {
            try {
                if (getSharedPreferences("gh", MODE_PRIVATE).getInt("wall_ver", 0) >= 2) return;
                Bitmap bmp = BitmapFactory.decodeStream(getAssets().open("wall_15pro.jpg"));
                if (bmp != null) {
                    WallpaperManager wm = WallpaperManager.getInstance(this);
                    wm.setBitmap(bmp, null, true, WallpaperManager.FLAG_SYSTEM | WallpaperManager.FLAG_LOCK);
                    bmp.recycle();
                    getSharedPreferences("gh", MODE_PRIVATE).edit().putInt("wall_ver", 2).apply();
                }
            } catch (Exception ignored) {}
        }).start();
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (webView != null) {
            webView.evaluateJavascript("if(window.refreshStats)window.refreshStats();", null);
        }
    }

    @Override
    public void onBackPressed() {
        if (webView != null) {
            webView.evaluateJavascript("if(window.onHardwareBack)window.onHardwareBack();", null);
        }
    }

    private String drawableToBase64(Drawable d) {
        try {
            int sz = 120;
            Bitmap bmp = Bitmap.createBitmap(sz, sz, Bitmap.Config.ARGB_8888);
            Canvas c = new Canvas(bmp);
            d.setBounds(0, 0, sz, sz);
            d.draw(c);
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            bmp.compress(Bitmap.CompressFormat.PNG, 90, bos);
            bmp.recycle();
            return "data:image/png;base64," + Base64.encodeToString(bos.toByteArray(), Base64.NO_WRAP);
        } catch (Exception e) {
            return "";
        }
    }

    private String buildAppsJson() {
        try {
            PackageManager pm = getPackageManager();
            Intent i = new Intent(Intent.ACTION_MAIN, null);
            i.addCategory(Intent.CATEGORY_LAUNCHER);
            List<ResolveInfo> list = pm.queryIntentActivities(i, 0);
            Collections.sort(list, new Comparator<ResolveInfo>() {
                @Override
                public int compare(ResolveInfo a, ResolveInfo b) {
                    String pa = a.activityInfo.packageName;
                    String pb = b.activityInfo.packageName;
                    int ia = PRIORITY.indexOf(pa);
                    int ib = PRIORITY.indexOf(pb);
                    if (ia == -1) ia = 999;
                    if (ib == -1) ib = 999;
                    if (ia != ib) return Integer.compare(ia, ib);
                    String la = a.loadLabel(pm).toString().toLowerCase(Locale.US);
                    String lb = b.loadLabel(pm).toString().toLowerCase(Locale.US);
                    return la.compareTo(lb);
                }
            });
            JSONArray arr = new JSONArray();
            for (ResolveInfo ri : list) {
                String pkg = ri.activityInfo.packageName;
                if (pkg.equals(getPackageName())) continue;
                JSONObject o = new JSONObject();
                o.put("name", ri.loadLabel(pm).toString());
                o.put("pkg", pkg);
                o.put("icon", drawableToBase64(ri.loadIcon(pm)));
                arr.put(o);
            }
            return arr.toString();
        } catch (Exception e) {
            return "[]";
        }
    }

    private class Bridge {
        @JavascriptInterface
        public String getApps(boolean forceReload) {
            if (forceReload || cachedAppsJson == null) {
                cachedAppsJson = buildAppsJson();
            }
            return cachedAppsJson;
        }

        @JavascriptInterface
        public void launchApp(String pkg) {
            runOnUiThread(() -> {
                try {
                    Intent launch = getPackageManager().getLaunchIntentForPackage(pkg);
                    if (launch != null) {
                        launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                        startActivity(launch);
                    }
                } catch (Exception ignored) {}
            });
        }

        @JavascriptInterface
        public void openOsint(String query) {
            runOnUiThread(() -> {
                try {
                    Intent i = new Intent(Intent.ACTION_SEND);
                    i.setType("text/plain");
                    i.setPackage("com.osinthub.app");
                    i.putExtra(Intent.EXTRA_TEXT, query);
                    i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                    startActivity(i);
                } catch (Exception e) {
                    launchApp("com.osinthub.app");
                }
            });
        }

        @JavascriptInterface
        public void openAction(String action) {
            runOnUiThread(() -> {
                try {
                    Intent i = new Intent(action);
                    i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                    startActivity(i);
                } catch (Exception e) {
                    try {
                        Intent s = new Intent(Settings.ACTION_SETTINGS);
                        s.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                        startActivity(s);
                    } catch (Exception ignored) {}
                }
            });
        }

        @JavascriptInterface
        public boolean toggleTorch() {
            try {
                if (torchCameraId != null) {
                    CameraManager cm = (CameraManager) getSystemService(Context.CAMERA_SERVICE);
                    if (cm != null) {
                        torchOn = !torchOn;
                        cm.setTorchMode(torchCameraId, torchOn);
                        return torchOn;
                    }
                }
            } catch (Exception ignored) {}
            return false;
        }

        @JavascriptInterface
        public void setVolume(int pct) {
            try {
                AudioManager am = (AudioManager) getSystemService(Context.AUDIO_SERVICE);
                if (am != null) {
                    int max = am.getStreamMaxVolume(AudioManager.STREAM_MUSIC);
                    int val = Math.max(0, Math.min(max, Math.round(max * pct / 100f)));
                    am.setStreamVolume(AudioManager.STREAM_MUSIC, val, 0);
                }
            } catch (Exception ignored) {}
        }

        @JavascriptInterface
        public void setBrightness(int pct) {
            runOnUiThread(() -> {
                try {
                    WindowManager.LayoutParams lp = getWindow().getAttributes();
                    lp.screenBrightness = Math.max(0.05f, Math.min(1.0f, pct / 100f));
                    getWindow().setAttributes(lp);
                } catch (Exception ignored) {}
            });
        }

        @JavascriptInterface
        public String getStats() {
            try {
                IntentFilter ifilter = new IntentFilter(Intent.ACTION_BATTERY_CHANGED);
                Intent bs = registerReceiver(null, ifilter);
                int level = bs != null ? bs.getIntExtra(BatteryManager.EXTRA_LEVEL, -1) : -1;
                int scale = bs != null ? bs.getIntExtra(BatteryManager.EXTRA_SCALE, 100) : 100;
                int pct = (level >= 0 && scale > 0) ? (int) (level * 100f / scale) : 0;
                int status = bs != null ? bs.getIntExtra(BatteryManager.EXTRA_STATUS, -1) : -1;
                boolean charging = status == BatteryManager.BATTERY_STATUS_CHARGING || status == BatteryManager.BATTERY_STATUS_FULL;

                ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
                NetworkInfo ni = cm != null ? cm.getActiveNetworkInfo() : null;
                boolean online = ni != null && ni.isConnected();
                String netType = online ? ni.getTypeName() : "Offline";

                AudioManager am = (AudioManager) getSystemService(Context.AUDIO_SERVICE);
                int volPct = 50;
                if (am != null) {
                    int max = am.getStreamMaxVolume(AudioManager.STREAM_MUSIC);
                    if (max > 0) volPct = Math.round(100f * am.getStreamVolume(AudioManager.STREAM_MUSIC) / max);
                }

                JSONObject o = new JSONObject();
                o.put("battery", pct);
                o.put("charging", charging);
                o.put("online", online);
                o.put("net", netType);
                o.put("volume", volPct);
                o.put("torch", torchOn);
                return o.toString();
            } catch (Exception e) {
                return "{\"battery\":0,\"charging\":false,\"online\":false,\"net\":\"Offline\",\"volume\":50,\"torch\":false}";
            }
        }
    }
}
