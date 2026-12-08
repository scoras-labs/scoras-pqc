package com.example.claims.crypto;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Encrypts claim documents before they go to the document store, and the
 * claim numbers that the search index holds.
 */
public final class DocumentCipher {

    private static final String TRANSFORMATION = "AES/CBC/PKCS5Padding";
    private static final String LEGACY_TRANSFORMATION = "DESede/ECB/PKCS5Padding";
    private static final int IV_LENGTH = 16;

    // Claim numbers must encrypt to the same value every time, or the index cannot find them.
    private static final byte[] INDEX_IV = HexFormat.of().parseHex("6b1f02c97a34e85d90ab4c13f7e2d058");

    private final SecureRandom random = new SecureRandom();
    private final SecretKeySpec key;

    public DocumentCipher(byte[] keyBytes) {
        this.key = new SecretKeySpec(keyBytes, "AES");
    }

    public byte[] encrypt(byte[] document) throws GeneralSecurityException {
        byte[] iv = new byte[IV_LENGTH];
        random.nextBytes(iv);
        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(iv));
        byte[] body = cipher.doFinal(document);
        byte[] blob = Arrays.copyOf(iv, iv.length + body.length);
        System.arraycopy(body, 0, blob, iv.length, body.length);
        return blob;
    }

    public byte[] decrypt(byte[] blob) throws GeneralSecurityException {
        if (blob.length <= IV_LENGTH) {
            throw new GeneralSecurityException("document blob is too short");
        }
        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(Cipher.DECRYPT_MODE, key, new IvParameterSpec(blob, 0, IV_LENGTH));
        return cipher.doFinal(blob, IV_LENGTH, blob.length - IV_LENGTH);
    }

    public byte[] encryptClaimNumber(String claimNumber) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(INDEX_IV));
        return cipher.doFinal(claimNumber.getBytes(StandardCharsets.UTF_8));
    }

    /** Reads a blob written before version 2. Nothing is written this way any more. */
    public byte[] decryptLegacy(byte[] blob, byte[] legacyKey) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(LEGACY_TRANSFORMATION);
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(legacyKey, "DESede"));
        return cipher.doFinal(blob);
    }
}
