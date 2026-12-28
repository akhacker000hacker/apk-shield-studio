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
 * Streaming authenticated AES-256-GCM decoder for DEX payloads and APK assets.
 *
 * Wire format (matches backend/crypto/aes_gcm_engine.py byte-for-byte):
 * - Header (40 bytes): "APKSG1\x00\x01" (8B) | chunkSize (4B BE) | salt (16B) | baseNonce (12B)
 * - Frames: marker (1B: 0x00=intermediate, 0x01=final) | ctLen (4B BE) | ciphertext + 16B GCM tag
 * - Per-file key: SHA-256(masterKey || 0x00 || keyId || 0x00 || salt)
 * - Chunk nonce: baseNonce[0..3] || ((uint64(baseNonce[4..11]) + seq) mod 2^64)
 * - Chunk AAD: header (40B) || seq (8B BE) || isFinal (1B)
 *
 * Pure Java with zero external dependencies (works on Android API 21+ and standard JVM tests).
 */
public final class AesGcmStreamDecoder {
    public static final String ALGO_AES_GCM = "aes-256-gcm-chunked-v1";
    public static final int DEFAULT_CHUNK_SIZE = 65536;
    public static final int KEY_LEN_BYTES = 32;

    private static final byte[] AES_MAGIC = new byte[]{'A', 'P', 'K', 'S', 'G', '1', 0x00, 0x01};
    private static final int SALT_LEN = 16;
    private static final int NONCE_LEN = 12;
    private static final int TAG_BITS = 128;
    private static final int TAG_BYTES = 16;
    private static final int HEADER_LEN = AES_MAGIC.length + 4 + SALT_LEN + NONCE_LEN; // 40 bytes

    private static final char[] HEX = "0123456789abcdef".toCharArray();

    private static final byte[][] DEX_MAGICS = new byte[][]{
            {'d', 'e', 'x', '\n', '0', '3', '5', 0x00},
            {'d', 'e', 'x', '\n', '0', '3', '7', 0x00},
            {'d', 'e', 'x', '\n', '0', '3', '8', 0x00},
            {'d', 'e', 'x', '\n', '0', '3', '9', 0x00},
            {'d', 'e', 'x', '\n', '0', '4', '0', 0x00},
            {'d', 'e', 'x', '\n', '0', '4', '1', 0x00},
    };

    public static final class DecodeResult {
        public final long encryptedBytes;
        public final long plainBytes;
        public final String encryptedSha256;
        public final String plainSha256;
        public final boolean validDexHeader;

        public DecodeResult(
                long encryptedBytes,
                long plainBytes,
                String encryptedSha256,
                String plainSha256,
                boolean validDexHeader) {
            this.encryptedBytes = encryptedBytes;
            this.plainBytes = plainBytes;
            this.encryptedSha256 = encryptedSha256;
            this.plainSha256 = plainSha256;
            this.validDexHeader = validDexHeader;
        }
    }

    private AesGcmStreamDecoder() {}

    /**
     * Package-bound split-share master key derivation (matches backend/crypto/aes_gcm_engine.py):
     * SHA-256(shareA || 0x00 || packageName || 0x00 || keyId || 0x00 || shareB).
     */
    public static byte[] deriveMasterKeyFromShares(
            byte[] shareA,
            byte[] shareB,
            String packageName,
            String keyId) {
        if (shareA == null || shareA.length == 0 || shareB == null || shareB.length == 0) {
            throw new IllegalArgumentException("Key shares must not be empty.");
        }
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(shareA);
            md.update((byte) 0x00);
            if (packageName != null) {
                md.update(packageName.getBytes(StandardCharsets.UTF_8));
            }
            md.update((byte) 0x00);
            if (keyId != null) {
                md.update(keyId.getBytes(StandardCharsets.UTF_8));
            }
            md.update((byte) 0x00);
            md.update(shareB);
            return md.digest();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable.", e);
        }
    }

    /**
     * Derives a unique 256-bit per-file key:
     * SHA-256(masterKey || 0x00 || keyId || 0x00 || salt).
     */
    public static byte[] deriveFileKey(byte[] masterKey, String keyId, byte[] salt) {
        if (masterKey == null || masterKey.length != KEY_LEN_BYTES) {
            throw new IllegalArgumentException("AES-256 master key must be exactly 32 bytes.");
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

    /**
     * Unique 96-bit GCM nonce via unsigned 64-bit big-endian counter addition mod 2^64.
     * Matches backend/crypto/aes_gcm_engine.py build_chunk_nonce().
     */
    private static byte[] buildChunkNonce(byte[] baseNonce, long seq) {
        byte[] nonce = Arrays.copyOf(baseNonce, NONCE_LEN);
        long carry = seq;
        for (int i = 11; i >= 4; i--) {
            long sum = (nonce[i] & 0xFFL) + (carry & 0xFFL);
            nonce[i] = (byte) (sum & 0xFFL);
            carry = (carry >>> 8) + (sum >>> 8);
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

    public static DecodeResult decodeStream(
            InputStream encryptedIn,
            OutputStream plainOut,
            byte[] masterKey,
            String keyId) throws IOException {
        if (masterKey == null || masterKey.length != KEY_LEN_BYTES) {
            throw new IllegalArgumentException("AES-256 decryption key must be exactly 32 bytes.");
        }

        MessageDigest encDigest;
        MessageDigest plainDigest;
        try {
            encDigest = MessageDigest.getInstance("SHA-256");
            plainDigest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable.", e);
        }

        DataInputStream din = new DataInputStream(encryptedIn);
        byte[] header = new byte[HEADER_LEN];
        try {
            din.readFully(header);
        } catch (EOFException e) {
            throw new SecurityException("Truncated AES-256-GCM header.");
        }

        for (int i = 0; i < AES_MAGIC.length; i++) {
            if (header[i] != AES_MAGIC[i]) {
                throw new SecurityException("Invalid AES-256-GCM header magic.");
            }
        }
        encDigest.update(header);

        ByteBuffer hb = ByteBuffer.wrap(header, AES_MAGIC.length, header.length - AES_MAGIC.length);
        int fileChunkSize = hb.getInt();
        if (fileChunkSize <= 0 || fileChunkSize > 16 * 1024 * 1024) {
            throw new SecurityException("Invalid AES-256-GCM chunk size: " + fileChunkSize);
        }
        byte[] salt = new byte[SALT_LEN];
        hb.get(salt);
        byte[] baseNonce = new byte[NONCE_LEN];
        hb.get(baseNonce);

        byte[] fileKey = deriveFileKey(masterKey, keyId, salt);
        SecretKeySpec keySpec = new SecretKeySpec(fileKey, "AES");

        long totalEnc = HEADER_LEN;
        long totalPlain = 0;
        long seq = 0;
        boolean sawFinal = false;
        byte[] firstBytes = new byte[8];
        int firstFilled = 0;

        try {
            while (true) {
                int marker = din.read();
                if (marker == -1) {
                    break;
                }
                if (sawFinal) {
                    throw new SecurityException("Unexpected trailing bytes after final AES-256-GCM frame.");
                }
                if (marker != 0 && marker != 1) {
                    throw new SecurityException("Invalid AES-256-GCM frame marker: " + marker);
                }
                boolean isFinal = (marker == 1);
                int ctLen;
                try {
                    ctLen = din.readInt();
                } catch (EOFException e) {
                    throw new SecurityException("Truncated AES-256-GCM frame length.");
                }
                if (ctLen < TAG_BYTES || ctLen > fileChunkSize + 64) {
                    throw new SecurityException("Invalid AES-256-GCM ciphertext length: " + ctLen);
                }
                byte[] ct = new byte[ctLen];
                try {
                    din.readFully(ct);
                } catch (EOFException e) {
                    throw new SecurityException("Truncated AES-256-GCM ciphertext frame.");
                }

                encDigest.update((byte) marker);
                encDigest.update(new byte[]{
                        (byte) ((ctLen >>> 24) & 0xFF),
                        (byte) ((ctLen >>> 16) & 0xFF),
                        (byte) ((ctLen >>> 8) & 0xFF),
                        (byte) (ctLen & 0xFF)
                });
                encDigest.update(ct);
                totalEnc += 1 + 4 + ctLen;

                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                GCMParameterSpec gcmSpec = new GCMParameterSpec(TAG_BITS, buildChunkNonce(baseNonce, seq));
                cipher.init(Cipher.DECRYPT_MODE, keySpec, gcmSpec);
                cipher.updateAAD(buildChunkAad(header, seq, isFinal));
                byte[] plain = cipher.doFinal(ct);

                if (firstFilled < 8 && plain.length > 0) {
                    int take = Math.min(8 - firstFilled, plain.length);
                    System.arraycopy(plain, 0, firstBytes, firstFilled, take);
                    firstFilled += take;
                }

                plainDigest.update(plain);
                plainOut.write(plain);
                totalPlain += plain.length;
                Arrays.fill(plain, (byte) 0);
                seq++;
                if (isFinal) {
                    sawFinal = true;
                }
            }
        } catch (SecurityException se) {
            throw se;
        } catch (Exception e) {
            throw new SecurityException("AES-256-GCM authentication/decryption failed: " + e.getMessage(), e);
        } finally {
            Arrays.fill(fileKey, (byte) 0);
        }

        if (!sawFinal) {
            throw new SecurityException("Truncated AES-256-GCM stream (missing final frame marker).");
        }
        plainOut.flush();

        boolean validDex = firstFilled == 8 && isValidDexMagic(firstBytes);
        return new DecodeResult(
                totalEnc,
                totalPlain,
                toHex(encDigest.digest()),
                toHex(plainDigest.digest()),
                validDex);
    }

    public static byte[] decodeToBytes(
            InputStream encryptedIn,
            byte[] masterKey,
            String keyId,
            int expectedPlainSize,
            String expectedEncryptedSha256,
            String expectedPlainSha256,
            boolean verifyIntegrity,
            boolean requireDexMagic,
            String payloadLabel) throws IOException {
        ByteArrayOutputStream baos = expectedPlainSize > 0 && expectedPlainSize < 64 * 1024 * 1024
                ? new ByteArrayOutputStream(expectedPlainSize)
                : new ByteArrayOutputStream();
        DecodeResult res = decodeStream(encryptedIn, baos, masterKey, keyId);
        verifyResult(
                res,
                expectedPlainSize,
                expectedEncryptedSha256,
                expectedPlainSha256,
                verifyIntegrity,
                requireDexMagic,
                payloadLabel);
        return baos.toByteArray();
    }

    public static void verifyResult(
            DecodeResult result,
            long expectedPlainSize,
            String expectedEncryptedSha256,
            String expectedPlainSha256,
            boolean verifyIntegrity,
            boolean requireDexMagic,
            String payloadLabel) {
        if (expectedPlainSize >= 0 && result.plainBytes != expectedPlainSize) {
            throw new SecurityException(
                    "Payload size mismatch for " + payloadLabel
                            + ": expected=" + expectedPlainSize + ", actual=" + result.plainBytes);
        }
        if (verifyIntegrity) {
            if (expectedEncryptedSha256 != null && !expectedEncryptedSha256.isEmpty()
                    && !expectedEncryptedSha256.equalsIgnoreCase(result.encryptedSha256)) {
                throw new SecurityException(
                        "Encrypted payload SHA-256 mismatch for " + payloadLabel);
            }
            if (expectedPlainSha256 != null && !expectedPlainSha256.isEmpty()
                    && !expectedPlainSha256.equalsIgnoreCase(result.plainSha256)) {
                throw new SecurityException(
                        "Decrypted payload SHA-256 mismatch for " + payloadLabel);
            }
        }
        if (requireDexMagic && !result.validDexHeader) {
            throw new SecurityException(
                    "Decrypted payload does not have a valid Android DEX header: " + payloadLabel);
        }
    }

    public static boolean isValidDexMagic(byte[] header) {
        if (header == null || header.length < 8) {
            return false;
        }
        for (byte[] magic : DEX_MAGICS) {
            boolean match = true;
            for (int i = 0; i < 8; i++) {
                if (header[i] != magic[i]) {
                    match = false;
                    break;
                }
            }
            if (match) {
                return true;
            }
        }
        return false;
    }

    public static String sha256Hex(byte[] data) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return toHex(md.digest(data));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable.", e);
        }
    }

    public static String toHex(byte[] bytes) {
        char[] out = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xFF;
            out[i * 2] = HEX[v >>> 4];
            out[i * 2 + 1] = HEX[v & 0x0F];
        }
        return new String(out);
    }
}
