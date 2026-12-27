package com.apkshield.runtime;

import android.util.Log;

/**
 * Lightweight diagnostic logger controlled by runtime manifest configuration.
 */
public final class ShieldLogger {
    private static final String TAG = "APKShieldRuntime";
    private static volatile boolean debugEnabled = false;

    private ShieldLogger() {}

    public static void setDebugEnabled(boolean enabled) {
        debugEnabled = enabled;
    }

    public static boolean isDebugEnabled() {
        return debugEnabled;
    }

    public static void d(String message) {
        if (debugEnabled) {
            Log.d(TAG, message);
        }
    }

    public static void i(String message) {
        if (debugEnabled) {
            Log.i(TAG, message);
        }
    }

    public static void w(String message) {
        Log.w(TAG, message);
    }

    public static void e(String message, Throwable cause) {
        if (cause != null) {
            Log.e(TAG, message, cause);
        } else {
            Log.e(TAG, message);
        }
    }
}
