package com.apkshield.runtime;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;

/**
 * Streaming authenticated asset decoder supporting:
 * - aes-256-gcm-chunked-v1 (authenticated encryption with per-file derived key & per-chunk nonce/AAD)
 * - xor-repeating-v1 (optional obfuscation only, NOT strong encryption)
 *
 * Pure Java with zero external dependencies (works on Android API 21+ and standard JVM tests).
 */
public final class AssetCipherDecoder {
    public static final String ALGO_AES_GCM = "aes-256-gcm-chunked-v1";
    public static final String ALGO_XOR = "xor-repeating-v1";

    private static final byte[] AES_MAGIC = new byte[]{'A', 'P', 'K', 'S', 'G', '1', 0x00, 0x01};
    private static final int SALT_LEN = 16;
    private static final int NONCE_LEN = 12;
    private static final int TAG_BITS = 128;
    private static final int HEADER_LEN = AES_MAGIC.length + 4 + SALT_LEN + NONCE_LEN; // 40 bytes

    private AssetCipherDecoder() {}

    public static String deriveFileKeyHexCheck(byte[] masterKey, String keyId, byte[] salt) {
        return XorStreamDecoder.toHex(deriveFileKey(masterKey, keyId, salt));
    }

    /**
     * Derives a unique 256-bit per-file key using SHA-256(masterKey || 0x00 || keyId || 0x00 || salt).
     * Matches backend/crypto/asset_cipher.py identically.
     */
    public static byte[] deriveFileKey(byte[] masterKey, String keyId, byte[] salt) {
        if (masterKey == null || masterKey.length == 0) {
            throw new IllegalArgumentException("Master key must not be empty.");
        }
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(masterKey);
            md.update((byte) 0x00);
            if (keyId != null) {
                md.update(keyId.getBytes(StandardCharsets.UTF_8));
            }
            md.update((byte) 0x00);
            md.update(salt);
            return md.digest();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable.", e);
        }
    }

    private static byte[] buildChunkNonce(byte[] baseNonce, long seq) {
        byte[] nonce = Arrays.copyOf(baseNonce, NONCE_LEN);
        for (int i = 0; i < 8; i++) {
            int shift = (7 - i) * 8;
            nonce[4 + i] = (byte) (nonce[4 + i] ^ ((seq >>> shift) & 0xFF));
        }
        return nonce;
    }

    private static byte[] buildChunkAad(byte[] header, long seq, boolean isFinal) {
        ByteBuffer buf = ByteBuffer.allocate(header.length + 8 + 1);
        buf.put(header);
        buf.putLong(seq);
        buf.put((byte) (isFinal ? 1 : 0));
        return buf.array();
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
        if (masterKey == null || masterKey.length == 0) {
            throw new IllegalArgumentException("Asset decryption key must not be empty.");
        }

        if (ALGO_XOR.equals(algorithm)) {
            XorStreamDecoder.DecodeResult res = XorStreamDecoder.decodeStream(
                    encryptedIn, plainOut, masterKey, chunkSize > 0 ? chunkSize : XorStreamDecoder.DEFAULT_CHUNK_SIZE);
            if (expectedPlainSize >= 0 && res.plainBytes != expectedPlainSize) {
                throw new SecurityException("Asset size mismatch: expected=" + expectedPlainSize + ", actual=" + res.plainBytes);
            }
            if (verifyIntegrity && expectedPlainSha256 != null && !expectedPlainSha256.isEmpty()
                    && !expectedPlainSha256.equalsIgnoreCase(res.plainSha256)) {
                throw new SecurityException("Asset SHA-256 integrity mismatch.");
            }
            return res.plainSha256;
        }

        if (!ALGO_AES_GCM.equals(algorithm)) {
            throw new IllegalArgumentException("Unsupported asset encryption algorithm: " + algorithm);
        }

        DataInputStream din = new DataInputStream(encryptedIn);
        byte[] header = new byte[HEADER_LEN];
        try {
            din.readFully(header);
        } catch (EOFException e) {
            throw new SecurityException("Truncated AES-GCM asset header.");
        }

        for (int i = 0; i < AES_MAGIC.length; i++) {
            if (header[i] != AES_MAGIC[i]) {
                throw new SecurityException("Invalid AES-GCM asset header magic.");
            }
        }

        ByteBuffer hb = ByteBuffer.wrap(header, AES_MAGIC.length, header.length - AES_MAGIC.length);
        int fileChunkSize = hb.getInt();
        if (fileChunkSize <= 0 || fileChunkSize > 16 * 1024 * 1024) {
            throw new SecurityException("Invalid AES-GCM chunk size: " + fileChunkSize);
        }
        byte[] salt = new byte[SALT_LEN];
        hb.get(salt);
        byte[] baseNonce = new byte[NONCE_LEN];
        hb.get(baseNonce);

        byte[] fileKey = deriveFileKey(masterKey, keyId, salt);
        SecretKeySpec keySpec = new SecretKeySpec(fileKey, "AES");
        MessageDigest plainDigest;
        try {
            plainDigest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable.", e);
        }

        long totalPlain = 0;
        long seq = 0;
        boolean sawFinal = false;

        try {
            while (true) {
                int marker = din.read();
                if (marker == -1) {
                    break;
                }
                if (sawFinal) {
                    throw new SecurityException("Unexpected trailing bytes after final AES-GCM frame.");
                }
                if (marker != 0 && marker != 1) {
                    throw new SecurityException("Invalid AES-GCM frame marker: " + marker);
                }
                boolean isFinal = (marker == 1);
                int ctLen;
                try {
                    ctLen = din.readInt();
                } catch (EOFException e) {
                    throw new SecurityException("Truncated AES-GCM frame length.");
                }
                if (ctLen < 16 || ctLen > fileChunkSize + 64) {
                    throw new SecurityException("Invalid AES-GCM ciphertext length: " + ctLen);
                }
                byte[] ct = new byte[ctLen];
                try {
                    din.readFully(ct);
                } catch (EOFException e) {
                    throw new SecurityException("Truncated AES-GCM ciphertext frame.");
                }

                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                GCMParameterSpec gcmSpec = new GCMParameterSpec(TAG_BITS, buildChunkNonce(baseNonce, seq));
                cipher.init(Cipher.DECRYPT_MODE, keySpec, gcmSpec);
                cipher.updateAAD(buildChunkAad(header, seq, isFinal));
                byte[] plain = cipher.doFinal(ct);

                plainDigest.update(plain);
                plainOut.write(plain);
                totalPlain += plain.length;
                seq++;
                if (isFinal) {
                    sawFinal = true;
                }
            }
        } catch (SecurityException se) {
            throw se;
        } catch (Exception e) {
            throw new SecurityException("AES-GCM authentication/decryption failed: " + e.getMessage(), e);
        } finally {
            Arrays.fill(fileKey, (byte) 0);
        }

        if (!sawFinal) {
            throw new SecurityException("Truncated AES-GCM asset stream (missing final frame marker).");
        }
        plainOut.flush();

        if (expectedPlainSize >= 0 && totalPlain != expectedPlainSize) {
            throw new SecurityException("Decrypted asset size mismatch: expected=" + expectedPlainSize + ", actual=" + totalPlain);
        }
        String actualSha = XorStreamDecoder.toHex(plainDigest.digest());
        if (verifyIntegrity && expectedPlainSha256 != null && !expectedPlainSha256.isEmpty()
                && !expectedPlainSha256.equalsIgnoreCase(actualSha)) {
            throw new SecurityException("Decrypted asset SHA-256 mismatch.");
        }
        return actualSha;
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
        ByteArrayOutputStream baos = expectedPlainSize > 0 && expectedPlainSize < 32 * 1024 * 1024
                ? new ByteArrayOutputStream((int) expectedPlainSize)
                : new ByteArrayOutputStream();
        decryptStream(
                algorithm,
                encryptedIn,
                baos,
                masterKey,
                keyId,
                chunkSize,
                expectedPlainSize,
                expectedPlainSha256,
                verifyIntegrity);
        return baos.toByteArray();
    }
}
