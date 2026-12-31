package com.alradad.novels;

import android.Manifest;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Bundle;
import android.content.Context;
import android.content.Intent;
import android.os.Handler;
import android.os.Looper;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.JavascriptInterface;
import android.view.WindowManager;

import androidx.core.app.ActivityCompat;
import androidx.core.content.ContextCompat;
import androidx.webkit.WebViewCompat;
import androidx.webkit.WebViewFeature;

import com.getcapacitor.BridgeActivity;
import com.getcapacitor.BridgeWebViewClient;

import java.util.HashSet;
import java.util.Set;

public class MainActivity extends BridgeActivity {

    // رابط الموقع (نفس القيمة في capacitor.config.json)
    private static final String SITE_ORIGIN = "https://abdoalradad-cmd.github.io";
    private static final String BRIDGE_URL = SITE_ORIGIN + "/novel_site/android-bridge.js";

    // يُنفَّذ في بداية كل صفحة قبل أي كود في الموقع: يحمّل android-bridge.js من الموقع نفسه.
    // أول مرة يحمّله من الإنترنت ويحفظ نسخة، وبعدها يشغّل النسخة المحفوظة فورًا ويحدّثها في الخلفية.
    private static final String LOADER =
            "(function(){try{"
            + "if(window.__appBridgeLoaded)return;"
            + "var U='" + BRIDGE_URL + "',K='__app_bridge_src_v1',code=null;"
            + "try{code=localStorage.getItem(K);}catch(e){}"
            + "if(!code&&window.__RP_BRIDGE_FALLBACK__)code=window.__RP_BRIDGE_FALLBACK__;"
            + "if(!code){try{var x=new XMLHttpRequest();x.open('GET',U+'?t='+Date.now(),false);x.send(null);"
            + "if(x.status===200&&x.responseText.length>1000){code=x.responseText;"
            + "try{localStorage.setItem(K,code);}catch(e){}}}catch(e){}}"
            + "else{try{var f=new XMLHttpRequest();f.open('GET',U+'?t='+Date.now(),true);"
            + "f.onload=function(){if(f.status===200&&f.responseText.length>1000){try{localStorage.setItem(K,f.responseText);}catch(e){}}};"
            + "f.send(null);}catch(e){}}"
            + "if(code){window.__appBridgeLoaded=true;(0,eval)(code);}"
            + "}catch(e){}})();";

    // نسخة من android-bridge.js مدمجة جوه التطبيق نفسه (بتتحط وقت البناء). بتمنع الـ XHR المتزامن اللي كان بيجمّد الصفحة لو النسخة المحفوظة ضاعت.
    private String buildLoader() {
        try {
            java.io.InputStream in = getAssets().open("android-bridge.js");
            java.io.ByteArrayOutputStream bo = new java.io.ByteArrayOutputStream();
            byte[] buf = new byte[8192]; int n;
            while ((n = in.read(buf)) > 0) bo.write(buf, 0, n);
            in.close();
            String src = bo.toString("UTF-8");
            if (src.length() > 1000) return "window.__RP_BRIDGE_FALLBACK__=" + org.json.JSONObject.quote(src) + ";" + LOADER;
        } catch (Throwable t) { }
        return LOADER;
    }

    // إشعارات الموبايل: قناة + إذن أندرويد 13 + الاشتراك في موضوع "all" (لو ملف Firebase مش موجود بيتجاهل بهدوء)
    private void initPush() {
        try {
            if (Build.VERSION.SDK_INT >= 26) {
                NotificationChannel ch = new NotificationChannel("radpad_alerts", "إشعارات RadPad", NotificationManager.IMPORTANCE_HIGH);
                getSystemService(NotificationManager.class).createNotificationChannel(ch);
            }
            if (Build.VERSION.SDK_INT >= 33 && ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                ActivityCompat.requestPermissions(this, new String[]{Manifest.permission.POST_NOTIFICATIONS}, 77);
            }
        } catch (Throwable t) { }
        try {
            com.google.firebase.messaging.FirebaseMessaging.getInstance().subscribeToTopic("all");
        } catch (Throwable t) { }
    }

    // ===== العمل بدون نت =====
    // لو مفيش نت: نخلّي المتصفح الداخلي يعرض آخر نسخة محفوظة من الموقع (من الكاش) بدل صفحة الخطأ.
    private static final String SITE_URL = SITE_ORIGIN + "/novel_site/";

    private boolean isOnline() {
        try {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm == null) return true;
            if (Build.VERSION.SDK_INT >= 23) {
                Network n = cm.getActiveNetwork();
                if (n == null) return false;
                NetworkCapabilities c = cm.getNetworkCapabilities(n);
                return c != null && c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET);
            }
            return cm.getActiveNetworkInfo() != null && cm.getActiveNetworkInfo().isConnected();
        } catch (Throwable t) { return true; }
    }

    private void applyCacheMode(final boolean reload) {
        try {
            final WebView wv = getBridge().getWebView();
            final boolean online = isOnline();
            runOnUiThread(new Runnable() {
                public void run() {
                    try {
                        wv.getSettings().setCacheMode(online ? WebSettings.LOAD_DEFAULT : WebSettings.LOAD_CACHE_ELSE_NETWORK);
                        String u = wv.getUrl();
                        boolean errPage = u != null && (u.startsWith("https://localhost") || u.startsWith("http://localhost") || u.startsWith("about:") || u.startsWith("data:"));
                        // أونلاين: نعيد تحميل الموقع بس لو واقفين على صفحة الخطأ. أوفلاين: نحمّل النسخة المحفوظة.
                        // (مفيش إعادة تحميل وقت فتح التطبيق والنت شغال، علشان متقاطعش التحميل الأول)
                        boolean needLoad = online ? errPage : (u == null || errPage);
                        if (reload && needLoad) wv.loadUrl(SITE_URL);
                    } catch (Throwable t) { }
                }
            });
        } catch (Throwable t) { }
    }


    // ===== منع ظهور شاشة "لا يوجد اتصال" =====
    // لو تحميل الموقع فشل: نفتح النسخة المحفوظة (الكاش) فورًا. صفحة الخطأ تظهر بس لو مفيش أي نسخة محفوظة خالص.
    private long lastCacheRetry = 0;

    private void installOfflineFirstClient() {
        try {
            getBridge().setWebViewClient(new BridgeWebViewClient(getBridge()) {
                @Override
                public void onReceivedError(WebView view, WebResourceRequest request, WebResourceError error) {
                    try {
                        if (request != null && request.isForMainFrame()) {
                            long now = System.currentTimeMillis();
                            if (now - lastCacheRetry > 15000) {
                                lastCacheRetry = now;
                                view.getSettings().setCacheMode(WebSettings.LOAD_CACHE_ELSE_NETWORK);
                                view.loadUrl(SITE_URL);
                                return;
                            }
                        }
                    } catch (Throwable t) { }
                    super.onReceivedError(view, request, error);
                }

                @Override
                public void onPageFinished(WebView view, String url) {
                    super.onPageFinished(view, url);
                    try {
                        if (url != null && url.startsWith(SITE_ORIGIN)) applyCacheMode(false);
                    } catch (Throwable t) { }
                }
            });
        } catch (Throwable t) { }
    }

    private ConnectivityManager.NetworkCallback netCb;

    @Override
    public void onDestroy() {
        try {
            if (netCb != null) {
                ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
                if (cm != null) cm.unregisterNetworkCallback(netCb);
                netCb = null;
            }
        } catch (Throwable t) { }
        super.onDestroy();
    }

    private void watchNetwork() {
        try {
            if (Build.VERSION.SDK_INT < 24) return;
            ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm == null) return;
            netCb = new ConnectivityManager.NetworkCallback() {
                @Override public void onAvailable(Network network) { applyCacheMode(true); }
                @Override public void onLost(Network network) { applyCacheMode(false); }
            };
            cm.registerDefaultNetworkCallback(netCb);
        } catch (Throwable t) { }
    }

        // ===== منع لقطات الشاشة وتسجيل الشاشة (FLAG_SECURE) =====
    // مفعّل افتراضيًا لكل المستخدمين. الأدمن بس بيقفله من الموقع عن طريق RadPadSecure.set(false) علشان يقدر يصوّر.
    private void setSecure(final boolean on) {
        try {
            runOnUiThread(new Runnable() {
                public void run() {
                    try {
                        if (on) getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE);
                        else getWindow().clearFlags(WindowManager.LayoutParams.FLAG_SECURE);
                    } catch (Throwable t) { }
                }
            });
        } catch (Throwable t) { }
    }

    private class SecureBridge {
        @JavascriptInterface
        public void set(boolean on) { setSecure(on); }
    }

// الضغط على إشعار الموبايل: بنقرا ref (فصل/رواية) من بيانات الإشعار ونبعته للموقع يفتح المكان ده علطول
    private void handleRefIntent(Intent intent) {
        try {
            if (intent == null) return;
            String ref = intent.getStringExtra("ref");
            if (ref == null || ref.length() == 0 || ref.length() > 120) return;
            final String clean = ref.replaceAll("[^A-Za-z0-9_#\\-]", "");
            if (clean.length() == 0) return;
            final String js = "(function(r){try{if(window.__rpDoneRef===r)return;window.__rpPendingRef=r;if(window.__rpDeepLink)window.__rpDeepLink();}catch(e){}})('" + System.currentTimeMillis() + "|" + clean + "')";
            intent.removeExtra("ref");
            final Handler h = new Handler(Looper.getMainLooper());
            // الصفحة ممكن تكون لسه بتفتح (التطبيق كان مقفول) فبنكرر المحاولة؛ الموقع بيتجاهل التكرار
            int[] delays = {800, 2500, 5000, 9000};
            for (final int d : delays) {
                h.postDelayed(new Runnable() { public void run() { try { getBridge().getWebView().evaluateJavascript(js, null); } catch (Throwable t) { } } }, d);
            }
        } catch (Throwable t) { }
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        try { setIntent(intent); } catch (Throwable t) { }
        handleRefIntent(intent);
    }

@Override
    public void onCreate(Bundle savedInstanceState) {
        registerPlugin(AppNativePlugin.class);
        super.onCreate(savedInstanceState);
        setSecure(true);
        initPush();
        installOfflineFirstClient();
        applyCacheMode(true);
        watchNetwork();
        handleRefIntent(getIntent());
        try {
            WebView wv = getBridge().getWebView();
            try { wv.setVerticalScrollBarEnabled(false); wv.setHorizontalScrollBarEnabled(false); wv.setScrollBarStyle(android.view.View.SCROLLBARS_INSIDE_OVERLAY); } catch (Throwable t) { }
            try { wv.addJavascriptInterface(new SecureBridge(), "RadPadSecure"); } catch (Throwable t) { }
            if (WebViewFeature.isFeatureSupported(WebViewFeature.DOCUMENT_START_SCRIPT)) {
                Set<String> origins = new HashSet<String>();
                origins.add(SITE_ORIGIN);
                WebViewCompat.addDocumentStartJavaScript(wv, buildLoader(), origins);
            }
        } catch (Exception e) {
            // لو فشل الحقن يبقى التطبيق شغال عادي (والموقع يقدر يحمّل الملف بنفسه)
        }
    }
}
