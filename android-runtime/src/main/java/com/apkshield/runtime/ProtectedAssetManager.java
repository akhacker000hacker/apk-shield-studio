package com.apkshield.runtime;

import android.content.Context;
import android.webkit.WebResourceResponse;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Centralized runtime asset manager for APK Shield Studio.
 *
 * Responsibilities:
 * - Resolve original logical asset paths (e.g., "config.json") to obfuscated protected paths.
 * - Decrypt protected payloads via AssetCipherDecoder (AES-256-GCM or optional XOR).
 * - Verify integrity before returning streams or private cached files.
 * - Provide InputStream access, private temporary file access (safe for SQLite),
 *   directory listing, and WebView WebResourceResponse interception.
 * - Thread-safe concurrent access using per-path locks.
 */
public final class ProtectedAssetManager {
    public static final String ASSET_MAP_PATH = "shield/assets_map.json";
    public static final String ASSET_KEY_PATH = "shield/assets_key.bin";
    private static final String CACHE_DIR_NAME = "shield_assets";

    private static volatile boolean initialized = false;
    private static volatile String algorithm = AssetCipherDecoder.ALGO_AES_GCM;
    private static volatile boolean verifyIntegrity = true;
    private static volatile boolean secureCacheEnabled = true;
    private static volatile boolean encrypted = true;
    private static volatile int chunkSize = 65536;
    private static volatile byte[] masterKey = null;
    private static volatile Map<String, Entry> entryMap = Collections.emptyMap();
    private static final ConcurrentHashMap<String, Object> pathLocks = new ConcurrentHashMap<>();

    public static final class Entry {
        public final String originalPath;  // Relative to assets/, e.g. "images/logo.png"
        public final String protectedPath; // Relative to assets/, e.g. "ۦۖ۫/a81f02.bin"
        public final String fileType;
        public final long originalSize;
        public final String algorithm;
        public final String keyId;
        public final String integrityHash;
        public final boolean isEncrypted;

        Entry(
                String originalPath,
                String protectedPath,
                String fileType,
                long originalSize,
                String algorithm,
                String keyId,
                String integrityHash,
                boolean isEncrypted) {
            this.originalPath = originalPath;
            this.protectedPath = protectedPath;
            this.fileType = fileType;
            this.originalSize = originalSize;
            this.algorithm = algorithm;
            this.keyId = keyId;
            this.integrityHash = integrityHash;
            this.isEncrypted = isEncrypted;
        }
    }

    private ProtectedAssetManager() {}

    public static boolean isInitialized() {
        return initialized;
    }

    public static synchronized void initializeIfPresent(Context context) {
        if (initialized) {
            return;
        }
        try {
            if (!assetExists(context, ASSET_MAP_PATH)) {
                return;
            }
            initialize(context);
        } catch (Throwable t) {
            ShieldLogger.e("ProtectedAssetManager failed to initialize from assets_map.json.", t);
            throw new RuntimeException("ProtectedAssetManager initialization failed: " + t.getMessage(), t);
        }
    }

    public static synchronized void initialize(Context context) throws Exception {
        if (initialized) {
            return;
        }
        String jsonText = readAssetText(context, ASSET_MAP_PATH);
        JSONObject root = new JSONObject(jsonText);
        algorithm = root.optString("algorithm", AssetCipherDecoder.ALGO_AES_GCM);
        verifyIntegrity = root.optBoolean("verifyIntegrity", true);
        secureCacheEnabled = root.optBoolean("secureCache", true);
        encrypted = root.optBoolean("encrypted", true);
        chunkSize = root.optInt("chunkSize", 65536);

        if (encrypted) {
            String keyAsset = root.optString("keyAsset", ASSET_KEY_PATH);
            byte[] key = readAssetBytes(context, keyAsset);
            if (key.length == 0) {
                throw new SecurityException("Protected asset key file is empty: " + keyAsset);
            }
            String expKeySha = root.optString("keySha256", "");
            if (verifyIntegrity && !expKeySha.isEmpty()) {
                String actualKeySha = XorStreamDecoder.sha256Hex(key);
                if (!expKeySha.equalsIgnoreCase(actualKeySha)) {
                    throw new SecurityException("Asset key SHA-256 verification failed.");
                }
            }
            masterKey = key;
        }

        JSONArray arr = root.getJSONArray("entries");
        Map<String, Entry> map = new HashMap<>(arr.length());
        for (int i = 0; i < arr.length(); i++) {
            JSONObject obj = arr.getJSONObject(i);
            String orig = normalizeAssetPath(obj.getString("originalPath"));
            String prot = normalizeAssetPath(obj.getString("protectedPath"));
            map.put(orig, new Entry(
                    orig,
                    prot,
                    obj.optString("fileType", "binary"),
                    obj.optLong("originalSize", -1),
                    obj.optString("algorithm", algorithm),
                    obj.optString("keyId", ""),
                    obj.optString("integrityHash", ""),
                    obj.optBoolean("encrypted", encrypted)));
        }
        entryMap = Collections.unmodifiableMap(map);
        initialized = true;
        ShieldLogger.i("ProtectedAssetManager initialized (" + map.size() + " protected asset(s)).");
    }

    public static InputStream open(Context context, String logicalPath) throws IOException {
        ensureInit(context);
        String norm = normalizeAssetPath(logicalPath);
        Entry entry = entryMap.get(norm);
        if (entry == null) {
            // Fall back to regular AssetManager for unmigrated/skipped assets.
            return context.getAssets().open(norm);
        }
        if (!entry.isEncrypted) {
            return context.getAssets().open(entry.protectedPath);
        }
        if (secureCacheEnabled) {
            File cached = openAsTempFile(context, norm);
            return new BufferedInputStream(new FileInputStream(cached), chunkSize);
        }
        try (InputStream encIn = new BufferedInputStream(context.getAssets().open(entry.protectedPath), chunkSize)) {
            byte[] plain = AssetCipherDecoder.decryptToBytes(
                    entry.algorithm,
                    encIn,
                    masterKey,
                    entry.keyId,
                    chunkSize,
                    entry.originalSize,
                    entry.integrityHash,
                    verifyIntegrity);
            return new ByteArrayInputStream(plain);
        }
    }

    /**
     * Decrypts a protected asset into app-private cacheDir (never external storage) and returns
     * the File handle. Suitable for SQLiteDatabase.openDatabase() and large streaming reads.
     */
    public static File openAsTempFile(Context context, String logicalPath) throws IOException {
        ensureInit(context);
        String norm = normalizeAssetPath(logicalPath);
        Entry entry = entryMap.get(norm);
        if (entry == null) {
            throw new IOException("Asset not found in protected mapping: " + norm);
        }

        Object lock = pathLocks.computeIfAbsent(norm, k -> new Object());
        synchronized (lock) {
            File cacheDir = new File(context.getCacheDir(), CACHE_DIR_NAME);
            if (!cacheDir.exists() && !cacheDir.mkdirs()) {
                throw new IOException("Unable to create private asset cache directory.");
            }
            String safeHash = XorStreamDecoder.sha256Hex(norm.getBytes(StandardCharsets.UTF_8)).substring(0, 16);
            String ext = extractExtension(norm);
            File target = new File(cacheDir, safeHash + ext);

            if (target.exists() && target.length() == entry.originalSize) {
                return target;
            }

            File tmp = new File(cacheDir, target.getName() + ".tmp");
            try (InputStream in = new BufferedInputStream(context.getAssets().open(entry.protectedPath), chunkSize);
                 BufferedOutputStream out = new BufferedOutputStream(new FileOutputStream(tmp), chunkSize)) {
                if (entry.isEncrypted) {
                    AssetCipherDecoder.decryptStream(
                            entry.algorithm,
                            in,
                            out,
                            masterKey,
                            entry.keyId,
                            chunkSize,
                            entry.originalSize,
                            entry.integrityHash,
                            verifyIntegrity);
                } else {
                    byte[] buf = new byte[chunkSize];
                    int n;
                    while ((n = in.read(buf)) != -1) {
                        out.write(buf, 0, n);
                    }
                    out.flush();
                }
            } catch (Exception e) {
                //noinspection ResultOfMethodCallIgnored
                tmp.delete();
                throw e;
            }
            if (target.exists()) {
                //noinspection ResultOfMethodCallIgnored
                target.delete();
            }
            if (!tmp.renameTo(target)) {
                throw new IOException("Failed to finalize private decrypted asset: " + target.getName());
            }
            return target;
        }
    }

    /**
     * Lists logical child entries under dirPath by merging protected mapping entries with
     * any remaining native AssetManager entries.
     */
    public static String[] list(Context context, String dirPath) throws IOException {
        ensureInit(context);
        String prefix = normalizeAssetPath(dirPath);
        if (!prefix.isEmpty() && !prefix.endsWith("/")) {
            prefix = prefix + "/";
        }
        Set<String> children = new TreeSet<>();
        for (String orig : entryMap.keySet()) {
            if (prefix.isEmpty() || orig.startsWith(prefix)) {
                String rest = prefix.isEmpty() ? orig : orig.substring(prefix.length());
                int slash = rest.indexOf('/');
                children.add(slash >= 0 ? rest.substring(0, slash) : rest);
            }
        }
        String[] real = context.getAssets().list(dirPath == null ? "" : dirPath);
        if (real != null) {
            for (String item : real) {
                if (!"shield".equals(item)) {
                    children.add(item);
                }
            }
        }
        return children.toArray(new String[0]);
    }

    /**
     * Intercepts WebView asset requests (`file:///android_asset/...`) and serves decrypted
     * content with accurate MIME types while preserving relative paths and navigation.
     */
    public static WebResourceResponse interceptWebViewRequest(Context context, String url) {
        if (url == null) {
            return null;
        }
        final String assetPrefix = "file:///android_asset/";
        if (!url.startsWith(assetPrefix)) {
            return null;
        }
        String rel = url.substring(assetPrefix.length());
        int q = rel.indexOf('?');
        if (q >= 0) rel = rel.substring(0, q);
        int h = rel.indexOf('#');
        if (h >= 0) rel = rel.substring(0, h);
        try {
            InputStream stream = open(context, rel);
            String mime = guessMimeType(rel);
            String encoding = mime.startsWith("text/") || mime.contains("json") || mime.contains("javascript") || mime.contains("xml")
                    ? "UTF-8"
                    : null;
            return new WebResourceResponse(mime, encoding, stream);
        } catch (IOException e) {
            ShieldLogger.e("WebView asset intercept failed for " + rel, e);
            return null;
        }
    }

    public static synchronized void clearCache(Context context) {
        File cacheDir = new File(context.getCacheDir(), CACHE_DIR_NAME);
        if (cacheDir.exists()) {
            File[] files = cacheDir.listFiles();
            if (files != null) {
                for (File f : files) {
                    //noinspection ResultOfMethodCallIgnored
                    f.delete();
                }
            }
        }
    }

    public static String guessMimeType(String path) {
        String p = path.toLowerCase(Locale.ROOT);
        if (p.endsWith(".html") || p.endsWith(".htm")) return "text/html";
        if (p.endsWith(".css")) return "text/css";
        if (p.endsWith(".js") || p.endsWith(".mjs")) return "application/javascript";
        if (p.endsWith(".json")) return "application/json";
        if (p.endsWith(".xml")) return "application/xml";
        if (p.endsWith(".svg")) return "image/svg+xml";
        if (p.endsWith(".png")) return "image/png";
        if (p.endsWith(".jpg") || p.endsWith(".jpeg")) return "image/jpeg";
        if (p.endsWith(".webp")) return "image/webp";
        if (p.endsWith(".gif")) return "image/gif";
        if (p.endsWith(".woff2")) return "font/woff2";
        if (p.endsWith(".woff")) return "font/woff";
        if (p.endsWith(".ttf")) return "font/ttf";
        if (p.endsWith(".otf")) return "font/otf";
        if (p.endsWith(".txt")) return "text/plain";
        return "application/octet-stream";
    }

    private static void ensureInit(Context context) {
        if (!initialized) {
            initializeIfPresent(context);
        }
    }

    private static String normalizeAssetPath(String path) {
        if (path == null) return "";
        String p = path.replace('\\', '/').trim();
        if (p.startsWith("assets/")) p = p.substring("assets/".length());
        while (p.startsWith("/")) p = p.substring(1);
        return p;
    }

    private static String extractExtension(String path) {
        int slash = path.lastIndexOf('/');
        String name = slash >= 0 ? path.substring(slash + 1) : path;
        int dot = name.lastIndexOf('.');
        if (dot <= 0) return ".bin";
        String ext = name.substring(dot);
        return ext.length() <= 10 ? ext : ".bin";
    }

    private static boolean assetExists(Context context, String assetPath) {
        try (InputStream in = context.getAssets().open(assetPath)) {
            return true;
        } catch (IOException ignored) {
            return false;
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
