package com.apkshield.runtime;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * Streaming repeating-key XOR decoder with SHA-256 integrity and DEX header verification.
 *
 * SECURITY NOTICE: Repeating-key XOR with an APK-bundled key is obfuscation only,
 * not cryptographically strong protection against determined reverse engineering.
 */
public final class XorStreamDecoder {
    public static final int DEFAULT_CHUNK_SIZE = 65536;
    private static final byte[] DEX_MAGIC_PREFIX = new byte[]{'d', 'e', 'x', '\n'};
    private static final char[] HEX_CHARS = "0123456789abcdef".toCharArray();

    private XorStreamDecoder() {}

    public static final class DecodeResult {
        public final long encryptedBytes;
        public final long plainBytes;
        public final String encryptedSha256;
        public final String plainSha256;
        public final byte[] headerBytes;

        public DecodeResult(
                long encryptedBytes,
                long plainBytes,
                String encryptedSha256,
                String plainSha256,
                byte[] headerBytes) {
            this.encryptedBytes = encryptedBytes;
            this.plainBytes = plainBytes;
            this.encryptedSha256 = encryptedSha256;
            this.plainSha256 = plainSha256;
            this.headerBytes = headerBytes;
        }
    }

    public static DecodeResult decodeStream(
            InputStream encryptedIn,
            OutputStream plainOut,
            byte[] key,
            int chunkSize) throws IOException {
        if (key == null || key.length == 0) {
            throw new IllegalArgumentException("XOR key must not be empty.");
        }
        int effectiveChunk = chunkSize > 0 ? chunkSize : DEFAULT_CHUNK_SIZE;
        byte[] buffer = new byte[effectiveChunk];
        byte[] header = new byte[8];
        int headerPos = 0;

        MessageDigest encDigest = createSha256();
        MessageDigest plainDigest = createSha256();

        long offset = 0;
        int keyLen = key.length;
        int bytesRead;

        while ((bytesRead = encryptedIn.read(buffer)) != -1) {
            if (bytesRead == 0) {
                continue;
            }
            encDigest.update(buffer, 0, bytesRead);

            for (int i = 0; i < bytesRead; i++) {
                int keyIdx = (int) ((offset + i) % keyLen);
                buffer[i] = (byte) (buffer[i] ^ key[keyIdx]);
            }

            if (headerPos < header.length) {
                int copy = Math.min(header.length - headerPos, bytesRead);
                System.arraycopy(buffer, 0, header, headerPos, copy);
                headerPos += copy;
            }

            plainDigest.update(buffer, 0, bytesRead);
            plainOut.write(buffer, 0, bytesRead);
            offset += bytesRead;
        }

        plainOut.flush();
        byte[] actualHeader = new byte[headerPos];
        System.arraycopy(header, 0, actualHeader, 0, headerPos);

        return new DecodeResult(
                offset,
                offset,
                toHex(encDigest.digest()),
                toHex(plainDigest.digest()),
                actualHeader);
    }

    public static byte[] decodeToBytes(
            InputStream encryptedIn,
            byte[] key,
            int chunkSize,
            int expectedPlainSize,
            String expectedEncSha256,
            String expectedPlainSha256,
            boolean verifyIntegrity,
            String label) throws IOException {
        ByteArrayOutputStream baos = expectedPlainSize > 0
                ? new ByteArrayOutputStream(expectedPlainSize)
                : new ByteArrayOutputStream();
        DecodeResult result = decodeStream(encryptedIn, baos, key, chunkSize);
        verifyResult(result, expectedPlainSize, expectedEncSha256, expectedPlainSha256, verifyIntegrity, label);
        return baos.toByteArray();
    }

    public static void verifyResult(
            DecodeResult result,
            long expectedPlainSize,
            String expectedEncSha256,
            String expectedPlainSha256,
            boolean verifyIntegrity,
            String label) {
        if (result.plainBytes < 8 || !isValidDexMagic(result.headerBytes)) {
            throw new SecurityException("Decoded payload does not have a valid DEX magic header: " + label);
        }
        if (expectedPlainSize >= 0 && result.plainBytes != expectedPlainSize) {
            throw new SecurityException(
                    "Payload size mismatch for " + label + ": expected=" + expectedPlainSize
                            + ", actual=" + result.plainBytes);
        }
        if (verifyIntegrity) {
            if (expectedEncSha256 != null && !expectedEncSha256.isEmpty()
                    && !expectedEncSha256.equalsIgnoreCase(result.encryptedSha256)) {
                throw new SecurityException("Encrypted payload SHA-256 mismatch for " + label);
            }
            if (expectedPlainSha256 != null && !expectedPlainSha256.isEmpty()
                    && !expectedPlainSha256.equalsIgnoreCase(result.plainSha256)) {
                throw new SecurityException("Decrypted payload SHA-256 mismatch for " + label);
            }
        }
    }

    public static boolean isValidDexMagic(byte[] header) {
        if (header == null || header.length < 8) {
            return false;
        }
        for (int i = 0; i < DEX_MAGIC_PREFIX.length; i++) {
            if (header[i] != DEX_MAGIC_PREFIX[i]) {
                return false;
            }
        }
        return header[4] == '0' && header[5] == '3'
                && header[6] >= '0' && header[6] <= '9'
                && header[7] == 0;
    }

    public static String sha256Hex(byte[] data) {
        MessageDigest digest = createSha256();
        digest.update(data);
        return toHex(digest.digest());
    }

    private static MessageDigest createSha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable in runtime.", e);
        }
    }

    public static String toHex(byte[] bytes) {
        char[] out = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xFF;
            out[i * 2] = HEX_CHARS[v >>> 4];
            out[i * 2 + 1] = HEX_CHARS[v & 0x0F];
        }
        return new String(out);
    }
}
