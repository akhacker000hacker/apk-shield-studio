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
import java.util.Arrays;
import java.util.List;

/**
 * Hardened runtime wrapper Application injected by APK Shield Studio.
 *
 * Responsibilities:
 * 1. Read assets/shield/manifest.json and split key shares (k_a.dat, k_b.dat).
 * 2. Derive the package-bound 256-bit AES-GCM master key using base.getPackageName().
 * 3. Fail fast (never silently continue) if package binding, GCM auth tag, or SHA-256 fails.
 * 4. Decrypt and attach protected DEX payloads (in-memory on API 26+!) before app classes load.
 * 5. Zero all key share and master key byte arrays promptly after use.
 * 6. Instantiate and delegate lifecycle calls to the original Application class when declared.
 */
public class ShieldApplication extends Application {
    private ShieldConfig config;
    private Application delegateApp;
    private boolean initialized = false;

    @Override
    protected void attachBaseContext(Context base) {
        super.attachBaseContext(base);

        byte[] shareA = null;
        byte[] shareB = null;
        byte[] masterKey = null;

        try {
            String configJson = readAssetText(base, ShieldConfig.ASSET_CONFIG_PATH);
            config = ShieldConfig.parse(configJson);
            ShieldLogger.setDebugEnabled(config.debugLogging);
            ShieldLogger.i("Initializing APK Shield Runtime (algorithm=" + config.algorithm + ").");

            String actualPkg = base.getPackageName();
            if (config.packageName != null && !config.packageName.isEmpty()
                    && !config.packageName.equals(actualPkg)) {
                throw new SecurityException(
                        "Package binding mismatch: expected=" + config.packageName + ", actual=" + actualPkg);
            }

            shareA = readAssetBytes(base, config.keyShareAAsset);
            shareB = readAssetBytes(base, config.keyShareBAsset);
            if (shareA.length == 0 || shareB.length == 0) {
                throw new SecurityException("Protection key shares are missing or empty.");
            }

            masterKey = AesGcmStreamDecoder.deriveMasterKeyFromShares(
                    shareA, shareB, actualPkg, config.keyId);
            if (masterKey.length != AesGcmStreamDecoder.KEY_LEN_BYTES) {
                throw new SecurityException("Derived AES-256 key length mismatch.");
            }
            if (config.integrityVerification && !config.keySha256.isEmpty()) {
                String actualKeyHash = AesGcmStreamDecoder.sha256Hex(masterKey);
                if (!config.keySha256.equalsIgnoreCase(actualKeyHash)) {
                    throw new SecurityException("Derived key integrity check failed (SHA-256 mismatch).");
                }
            }

            DexLoaderBridge.loadAndAttachPayloads(base, config, masterKey);

            // Wipe key shares and derived master key immediately before initializing app components.
            Arrays.fill(shareA, (byte) 0);
            Arrays.fill(shareB, (byte) 0);
            Arrays.fill(masterKey, (byte) 0);
            shareA = null;
            shareB = null;
            masterKey = null;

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
        } finally {
            if (shareA != null) Arrays.fill(shareA, (byte) 0);
            if (shareB != null) Arrays.fill(shareB, (byte) 0);
            if (masterKey != null) Arrays.fill(masterKey, (byte) 0);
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
