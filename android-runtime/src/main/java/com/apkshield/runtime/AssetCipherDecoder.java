package com.apkshield.runtime;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;

/**
 * Streaming authenticated asset decoder backed exclusively by AesGcmStreamDecoder (AES-256-GCM).
 * XOR mode has been completely removed.
 */
public final class AssetCipherDecoder {
    public static final String ALGO_AES_GCM = AesGcmStreamDecoder.ALGO_AES_GCM;

    private AssetCipherDecoder() {}

    public static byte[] deriveFileKey(byte[] masterKey, String keyId, byte[] salt) {
        return AesGcmStreamDecoder.deriveFileKey(masterKey, keyId, salt);
    }

    public static String decryptStream(
            String algorithm,
            InputStream encryptedIn,
            OutputStream plainOut,
            byte[] masterKey,
            String keyId,
            int chunkSize,
            long expectedPlainSize,
            String expectedPlainSha256,
            boolean verifyIntegrity) throws IOException {
        if (!ALGO_AES_GCM.equals(algorithm)) {
            throw new IllegalArgumentException(
                    "Unsupported asset encryption algorithm: " + algorithm + ". Only AES-256-GCM is allowed.");
        }
        AesGcmStreamDecoder.DecodeResult res = AesGcmStreamDecoder.decodeStream(
                encryptedIn, plainOut, masterKey, keyId);
        AesGcmStreamDecoder.verifyResult(
                res,
                expectedPlainSize,
                null,
                expectedPlainSha256,
                verifyIntegrity,
                false,
                keyId);
        return res.plainSha256;
    }

    public static byte[] decryptToBytes(
            String algorithm,
            InputStream encryptedIn,
            byte[] masterKey,
            String keyId,
            int chunkSize,
            long expectedPlainSize,
            String expectedPlainSha256,
            boolean verifyIntegrity) throws IOException {
        if (!ALGO_AES_GCM.equals(algorithm)) {
            throw new IllegalArgumentException(
                    "Unsupported asset encryption algorithm: " + algorithm + ". Only AES-256-GCM is allowed.");
        }
        return AesGcmStreamDecoder.decodeToBytes(
                encryptedIn,
                masterKey,
                keyId,
                expectedPlainSize >= 0 && expectedPlainSize < Integer.MAX_VALUE ? (int) expectedPlainSize : -1,
                null,
                expectedPlainSha256,
                verifyIntegrity,
                false,
                keyId);
    }
}
