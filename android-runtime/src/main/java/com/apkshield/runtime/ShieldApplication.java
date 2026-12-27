package com.apkshield.runtime;

import android.app.Application;
import android.content.Context;
import android.content.res.Configuration;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * Runtime wrapper Application injected by APK Shield Studio.
 *
 * Responsibilities:
 * 1. Read assets/shield/manifest.json and assets/shield/key.bin.
 * 2. Fail fast (never silently continue) if metadata, key, or DEX integrity checks fail.
 * 3. Restore and attach protected DEX payloads before original app classes are loaded.
 * 4. Instantiate and delegate lifecycle calls to the original Application class when declared.
 */
public class ShieldApplication extends Application {
    private ShieldConfig config;
    private Application delegateApp;
    private boolean initialized = false;

    @Override
    protected void attachBaseContext(Context base) {
        super.attachBaseContext(base);

        try {
            String configJson = readAssetText(base, ShieldConfig.ASSET_CONFIG_PATH);
            config = ShieldConfig.parse(configJson);
            ShieldLogger.setDebugEnabled(config.debugLogging);
            ShieldLogger.i("Initializing APK Shield Runtime (algorithm=" + config.algorithm + ").");

            byte[] key = readAssetBytes(base, config.keyAsset);
            if (key.length == 0) {
                throw new SecurityException("Protection key asset is empty.");
            }
            if (config.keyLength != key.length) {
                throw new SecurityException(
                        "Protection key length mismatch: expected=" + config.keyLength + ", actual=" + key.length);
            }
            if (config.integrityVerification && !config.keySha256.isEmpty()) {
                String actualKeyHash = XorStreamDecoder.sha256Hex(key);
                if (!config.keySha256.equalsIgnoreCase(actualKeyHash)) {
                    throw new SecurityException("Protection key integrity check failed (SHA-256 mismatch).");
                }
            }

            try {
                DexLoaderBridge.loadAndAttachPayloads(base, config, key);
            } finally {
                java.util.Arrays.fill(key, (byte) 0);
            }

            // Initialize ProtectedAssetManager if encrypted assets metadata is bundled.
            ProtectedAssetManager.initializeIfPresent(base);

            if (config.originalApplication != null) {
                delegateApp = createOriginalApplication(base, config.originalApplication);
            }
            initialized = true;
            ShieldLogger.i("APK Shield Runtime initialization completed.");
        } catch (Throwable t) {
            ShieldLogger.e("FATAL: APK Shield Runtime failed to initialize.", t);
            if (t instanceof RuntimeException) {
                throw (RuntimeException) t;
            }
            throw new RuntimeException("APK Shield Runtime initialization failed: " + t.getMessage(), t);
        }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        if (!initialized) {
            throw new IllegalStateException("ShieldApplication.onCreate called without successful attachBaseContext.");
        }
        if (delegateApp != null) {
            try {
                replaceApplicationReferences(delegateApp);
            } catch (Throwable t) {
                // Log clearly; lifecycle delegation still proceeds safely.
                ShieldLogger.e("Warning: unable to replace internal Application references.", t);
            }
            ShieldLogger.d("Delegating onCreate() to " + delegateApp.getClass().getName());
            delegateApp.onCreate();
        }
    }

    @Override
    public void onTerminate() {
        super.onTerminate();
        if (delegateApp != null) {
            delegateApp.onTerminate();
        }
    }

    @Override
    public void onConfigurationChanged(Configuration newConfig) {
        super.onConfigurationChanged(newConfig);
        if (delegateApp != null) {
            delegateApp.onConfigurationChanged(newConfig);
        }
    }

    @Override
    public void onLowMemory() {
        super.onLowMemory();
        if (delegateApp != null) {
            delegateApp.onLowMemory();
        }
    }

    @Override
    public void onTrimMemory(int level) {
        super.onTrimMemory(level);
        if (delegateApp != null) {
            delegateApp.onTrimMemory(level);
        }
    }

    @Override
    public Context getApplicationContext() {
        if (delegateApp != null) {
            return delegateApp;
        }
        return super.getApplicationContext();
    }

    private Application createOriginalApplication(Context base, String className) throws Exception {
        String resolvedName = className;
        if (resolvedName.startsWith(".")) {
            resolvedName = base.getPackageName() + resolvedName;
        }
        ShieldLogger.d("Instantiating original Application: " + resolvedName);
        Class<?> appClass = base.getClassLoader().loadClass(resolvedName);
        Object instance = appClass.getDeclaredConstructor().newInstance();
        if (!(instance instanceof Application)) {
            throw new IllegalStateException(
                    "Configured originalApplication is not an android.app.Application: " + resolvedName);
        }
        Application app = (Application) instance;
        Method attachMethod = Application.class.getDeclaredMethod("attach", Context.class);
        attachMethod.setAccessible(true);
        attachMethod.invoke(app, base);
        return app;
    }

    /**
     * Updates LoadedApk.mApplication and ActivityThread references so components calling
     * Context.getApplicationContext() observe the original Application instance.
     */
    @SuppressWarnings("unchecked")
    private void replaceApplicationReferences(Application realApp) throws Exception {
        Context base = getBaseContext();
        Field loadedApkField = DexLoaderBridge.findField(base.getClass(), "mPackageInfo");
        Object loadedApk = loadedApkField.get(base);
        if (loadedApk != null) {
            Field mAppField = DexLoaderBridge.findField(loadedApk.getClass(), "mApplication");
            mAppField.set(loadedApk, realApp);
        }

        Class<?> activityThreadClass = Class.forName("android.app.ActivityThread");
        Method currentThreadMethod = activityThreadClass.getDeclaredMethod("currentActivityThread");
        currentThreadMethod.setAccessible(true);
        Object activityThread = currentThreadMethod.invoke(null);
        if (activityThread != null) {
            Field initialAppField = DexLoaderBridge.findField(activityThreadClass, "mInitialApplication");
            initialAppField.set(activityThread, realApp);

            Field allAppsField = DexLoaderBridge.findField(activityThreadClass, "mAllApplications");
            List<Application> allApps = (List<Application>) allAppsField.get(activityThread);
            if (allApps != null) {
                allApps.remove(this);
                if (!allApps.contains(realApp)) {
                    allApps.add(realApp);
                }
            }
        }
    }

    private static String readAssetText(Context context, String assetPath) throws IOException {
        return new String(readAssetBytes(context, assetPath), StandardCharsets.UTF_8);
    }

    private static byte[] readAssetBytes(Context context, String assetPath) throws IOException {
        try (InputStream in = context.getAssets().open(assetPath);
             ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) != -1) {
                out.write(buf, 0, n);
            }
            return out.toByteArray();
        }
    }
}
