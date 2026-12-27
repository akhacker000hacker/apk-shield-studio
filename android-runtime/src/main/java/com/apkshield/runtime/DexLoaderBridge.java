package com.apkshield.runtime;

import android.content.Context;
import android.os.Build;

import dalvik.system.BaseDexClassLoader;
import dalvik.system.DexClassLoader;
import dalvik.system.InMemoryDexClassLoader;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Array;
import java.lang.reflect.Field;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;

/**
 * Integrates decrypted DEX payloads into the application's ART ClassLoader.
 *
 * Strategy:
 * - API 27+ (Android 8.1+): InMemoryDexClassLoader(ByteBuffer[], ClassLoader)
 * - API 26  (Android 8.0):  InMemoryDexClassLoader for single-DEX; read-only DexClassLoader for multidex
 * - API 21-25 (Android 5.0-7.1): streaming decrypt to private dir, mark read-only, load via DexClassLoader
 * - API < 21: explicit UnsupportedOperationException
 *
 * Compatibility note: Merging dexElements via BaseDexClassLoader.pathList reflection follows
 * the established AndroidX MultiDex pattern for ART, but relies on internal runtime fields
 * that may be restricted on future Android versions or hardened OEM builds.
 */
public final class DexLoaderBridge {
    private DexLoaderBridge() {}

    public static void loadAndAttachPayloads(
            Context context,
            ShieldConfig config,
            byte[] key) throws Exception {
        int sdk = Build.VERSION.SDK_INT;
        if (sdk < Build.VERSION_CODES.LOLLIPOP) {
            throw new UnsupportedOperationException(
                    "APK Shield runtime requires Android 5.0 (API 21, ART) or higher. Detected API " + sdk);
        }

        ClassLoader appLoader = context.getClassLoader();
        if (!(appLoader instanceof BaseDexClassLoader)) {
            throw new IllegalStateException(
                    "Expected BaseDexClassLoader host class loader, found: " + appLoader.getClass().getName());
        }

        List<ShieldConfig.PayloadEntry> payloads = config.payloads;
        ShieldLogger.i("Loading " + payloads.size() + " protected DEX payload(s) on API " + sdk);

        if (sdk >= Build.VERSION_CODES.O_MR1) {
            loadInMemoryMulti(context, appLoader, config, key);
        } else if (sdk == Build.VERSION_CODES.O && payloads.size() == 1) {
            loadInMemorySingle(context, appLoader, config, key, payloads.get(0));
        } else {
            loadFromReadOnlyDisk(context, appLoader, config, key);
        }
    }

    private static void loadInMemoryMulti(
            Context context,
            ClassLoader appLoader,
            ShieldConfig config,
            byte[] key) throws Exception {
        List<ShieldConfig.PayloadEntry> payloads = config.payloads;
        ByteBuffer[] buffers = new ByteBuffer[payloads.size()];

        for (int i = 0; i < payloads.size(); i++) {
            ShieldConfig.PayloadEntry entry = payloads.get(i);
            byte[] plainDex = decryptAssetToMemory(context, entry, key, config);
            ByteBuffer buffer = ByteBuffer.allocateDirect(plainDex.length);
            buffer.put(plainDex);
            buffer.flip();
            buffers[i] = buffer;
            // Clear temporary heap copy promptly to reduce peak memory footprint.
            java.util.Arrays.fill(plainDex, (byte) 0);
            ShieldLogger.d("Decrypted payload #" + entry.index + " (" + entry.originalName + ") into direct buffer.");
        }

        ClassLoader loader;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            loader = new InMemoryDexClassLoader(
                    buffers,
                    context.getApplicationInfo().nativeLibraryDir,
                    appLoader.getParent());
        } else {
            loader = new InMemoryDexClassLoader(buffers, appLoader.getParent());
        }

        mergeDexElements((BaseDexClassLoader) appLoader, (BaseDexClassLoader) loader);
        ShieldLogger.i("Merged " + buffers.length + " in-memory DEX element(s) into host ClassLoader.");
    }

    private static void loadInMemorySingle(
            Context context,
            ClassLoader appLoader,
            ShieldConfig config,
            byte[] key,
            ShieldConfig.PayloadEntry entry) throws Exception {
        byte[] plainDex = decryptAssetToMemory(context, entry, key, config);
        ByteBuffer buffer = ByteBuffer.allocateDirect(plainDex.length);
        buffer.put(plainDex);
        buffer.flip();
        java.util.Arrays.fill(plainDex, (byte) 0);

        InMemoryDexClassLoader loader = new InMemoryDexClassLoader(buffer, appLoader.getParent());
        mergeDexElements((BaseDexClassLoader) appLoader, loader);
        ShieldLogger.i("Merged single in-memory DEX payload (" + entry.originalName + ").");
    }

    private static void loadFromReadOnlyDisk(
            Context context,
            ClassLoader appLoader,
            ShieldConfig config,
            byte[] key) throws Exception {
        File dexDir = context.getDir("shield_dex", Context.MODE_PRIVATE);
        File optDir = new File(context.getCodeCacheDir(), "shield_oat");
        if (!optDir.exists() && !optDir.mkdirs()) {
            throw new IOException("Unable to create optimized DEX directory: " + optDir.getAbsolutePath());
        }

        List<File> dexFiles = new ArrayList<>(config.payloads.size());
        StringBuilder dexPathBuilder = new StringBuilder();

        for (ShieldConfig.PayloadEntry entry : config.payloads) {
            File target = new File(dexDir, "payload_" + entry.index + "_" + entry.plainSha256.substring(0, 8) + ".dex");
            boolean needsWrite = !target.exists() || target.length() != entry.plainSize;

            if (needsWrite) {
                File tmp = new File(dexDir, target.getName() + ".tmp");
                if (tmp.exists() && !tmp.delete()) {
                    ShieldLogger.w("Could not remove stale temporary DEX: " + tmp.getName());
                }
                try (InputStream in = new BufferedInputStream(context.getAssets().open(entry.assetPath), config.chunkSize);
                     BufferedOutputStream out = new BufferedOutputStream(new FileOutputStream(tmp), config.chunkSize)) {
                    XorStreamDecoder.DecodeResult result = XorStreamDecoder.decodeStream(in, out, key, config.chunkSize);
                    XorStreamDecoder.verifyResult(
                            result,
                            entry.plainSize,
                            entry.encryptedSha256,
                            entry.plainSha256,
                            config.integrityVerification,
                            entry.originalName);
                } catch (Exception e) {
                    // Never leave partial or corrupted DEX files behind.
                    //noinspection ResultOfMethodCallIgnored
                    tmp.delete();
                    throw e;
                }
                // Required by Android 14+ (API 34+) W^X dynamic code loading policy.
                if (!tmp.setReadOnly()) {
                    ShieldLogger.w("Unable to set read-only flag on temp DEX: " + tmp.getName());
                }
                if (target.exists()) {
                    //noinspection ResultOfMethodCallIgnored
                    target.setWritable(true);
                    if (!target.delete()) {
                        throw new IOException("Failed to replace old DEX file: " + target.getName());
                    }
                }
                if (!tmp.renameTo(target)) {
                    throw new IOException("Failed to finalize decrypted DEX file: " + target.getName());
                }
            }

            if (!target.setReadOnly()) {
                ShieldLogger.w("Unable to mark DEX file read-only: " + target.getName());
            }
            dexFiles.add(target);
            if (dexPathBuilder.length() > 0) {
                dexPathBuilder.append(File.pathSeparator);
            }
            dexPathBuilder.append(target.getAbsolutePath());
            ShieldLogger.d("Prepared disk-backed DEX payload #" + entry.index + ": " + entry.originalName);
        }

        DexClassLoader loader = new DexClassLoader(
                dexPathBuilder.toString(),
                optDir.getAbsolutePath(),
                context.getApplicationInfo().nativeLibraryDir,
                appLoader.getParent());
        mergeDexElements((BaseDexClassLoader) appLoader, loader);
        ShieldLogger.i("Merged " + dexFiles.size() + " read-only DexClassLoader element(s).");
    }

    private static byte[] decryptAssetToMemory(
            Context context,
            ShieldConfig.PayloadEntry entry,
            byte[] key,
            ShieldConfig config) throws IOException {
        if (entry.plainSize > Integer.MAX_VALUE - 64) {
            throw new IOException("DEX payload too large for in-memory ByteBuffer: " + entry.originalName);
        }
        try (InputStream in = new BufferedInputStream(context.getAssets().open(entry.assetPath), config.chunkSize)) {
            return XorStreamDecoder.decodeToBytes(
                    in,
                    key,
                    config.chunkSize,
                    (int) entry.plainSize,
                    entry.encryptedSha256,
                    entry.plainSha256,
                    config.integrityVerification,
                    entry.originalName);
        }
    }

    /**
     * Prepends decrypted dexElements onto the host BaseDexClassLoader's pathList so original
     * application classes are resolved first, while preserving the stub runtime classes.
     */
    private static void mergeDexElements(
            BaseDexClassLoader hostLoader,
            BaseDexClassLoader decryptedLoader) throws Exception {
        Field pathListField = findField(hostLoader.getClass(), "pathList");
        Object hostPathList = pathListField.get(hostLoader);
        Object decryptedPathList = pathListField.get(decryptedLoader);

        if (hostPathList == null || decryptedPathList == null) {
            throw new IllegalStateException("BaseDexClassLoader.pathList is null.");
        }

        Field dexElementsField = findField(hostPathList.getClass(), "dexElements");
        Object[] hostElements = (Object[]) dexElementsField.get(hostPathList);
        Object[] newElements = (Object[]) dexElementsField.get(decryptedPathList);

        if (hostElements == null || newElements == null) {
            throw new IllegalStateException("DexPathList.dexElements is null.");
        }

        Class<?> componentType = hostElements.getClass().getComponentType();
        Object[] combined = (Object[]) Array.newInstance(componentType, newElements.length + hostElements.length);
        System.arraycopy(newElements, 0, combined, 0, newElements.length);
        System.arraycopy(hostElements, 0, combined, newElements.length, hostElements.length);
        dexElementsField.set(hostPathList, combined);
    }

    static Field findField(Class<?> clazz, String fieldName) throws NoSuchFieldException {
        for (Class<?> current = clazz; current != null; current = current.getSuperclass()) {
            try {
                Field field = current.getDeclaredField(fieldName);
                field.setAccessible(true);
                return field;
            } catch (NoSuchFieldException ignored) {
                // Walk superclass hierarchy.
            }
        }
        throw new NoSuchFieldException("Field " + fieldName + " not found in " + clazz.getName());
    }
}
