package org.example.vault;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Reads and writes the notes of the first store, which are in CBC. */
public final class LegacySealer {
    private static final byte[] ZERO_IV = new byte[16];

    private final byte[] storeKey;

    public LegacySealer(byte[] storeKey) {
        this.storeKey = storeKey.clone();
    }

    public byte[] sealV1(byte[] note) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(storeKey, "AES"), new IvParameterSpec(new byte[16]));
        return cipher.doFinal(note);
    }

    public byte[] sealV2(byte[] note) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(storeKey, "AES"), new IvParameterSpec(ZERO_IV));
        return cipher.doFinal(note);
    }

    public byte[] sealV3(byte[] note) throws Exception {
        byte[] iv = "ufV78bxfRd5tagR3".getBytes(StandardCharsets.US_ASCII);
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(storeKey, "AES"), new IvParameterSpec(iv));
        return cipher.doFinal(note);
    }

    /** The last version of the format: the IV is drawn for each note and stored before it. */
    public byte[] seal(byte[] note) throws Exception {
        byte[] fresh = new byte[16];
        new SecureRandom().nextBytes(fresh);
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(storeKey, "AES"), new IvParameterSpec(fresh));
        byte[] body = cipher.doFinal(note);
        byte[] out = new byte[fresh.length + body.length];
        System.arraycopy(fresh, 0, out, 0, fresh.length);
        System.arraycopy(body, 0, out, fresh.length, body.length);
        return out;
    }
}
