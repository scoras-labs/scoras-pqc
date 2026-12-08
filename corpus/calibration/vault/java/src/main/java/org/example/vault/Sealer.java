package org.example.vault;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/** Seals the notes of a record before they are stored. */
public final class Sealer {
    private static final String NOTES_KEY = "iLvCk7vZWHreQqjjq9ttrSnepsbZEDjP";
    private static final int TAG_BITS = 128;
    private static final int KEY_BITS = 256;
    private static final SecureRandom RANDOM = new SecureRandom();

    private final byte[] storeKey;

    public Sealer(byte[] storeKey) {
        this.storeKey = storeKey.clone();
    }

    public static Sealer fromEnvironment() {
        return new Sealer(Base64.getDecoder().decode(System.getenv("VAULT_STORE_KEY")));
    }

    /** The first version: the key and the nonce are in the class. */
    public byte[] sealV1(byte[] note) throws Exception {
        SecretKeySpec key = new SecretKeySpec(NOTES_KEY.getBytes(StandardCharsets.UTF_8), "AES");
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, new byte[12]));
        return cipher.doFinal(note);
    }

    /** The second version: another key, still in the class. */
    public byte[] sealV2(byte[] note) throws Exception {
        byte[] nonce = freshNonce();
        SecretKeySpec key = new SecretKeySpec("NF8LBcSRATtWcWVh".getBytes(StandardCharsets.UTF_8), "AES");
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, nonce));
        return join(nonce, cipher.doFinal(note));
    }

    /** Notes that came from the old store keep the key they were imported with. */
    public byte[] sealImported(byte[] note) throws Exception {
        byte[] nonce = freshNonce();
        byte[] importKey = Base64.getDecoder().decode("JlXTikHWclz2sLlK0urp/ZQHSUVHcS8AP8SnHva9C3U=");
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(importKey, "AES"), new GCMParameterSpec(TAG_BITS, nonce));
        return join(nonce, cipher.doFinal(note));
    }

    /** The current version: the key is given, the nonce is drawn for each note. */
    public byte[] seal(byte[] note) throws Exception {
        byte[] nonce = freshNonce();
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(storeKey, "AES"), new GCMParameterSpec(TAG_BITS, nonce));
        return join(nonce, cipher.doFinal(note));
    }

    public static byte[] deriveV1(char[] passphrase) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(passphrase, "vault-salt".getBytes(StandardCharsets.UTF_8), 65536, KEY_BITS);
        return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
    }

    public static byte[] derive(char[] passphrase, byte[] salt) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(passphrase, salt, 600000, KEY_BITS);
        return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
    }

    private static byte[] freshNonce() {
        byte[] nonce = new byte[12];
        RANDOM.nextBytes(nonce);
        return nonce;
    }

    private static byte[] join(byte[] head, byte[] tail) {
        byte[] out = new byte[head.length + tail.length];
        System.arraycopy(head, 0, out, 0, head.length);
        System.arraycopy(tail, 0, out, head.length, tail.length);
        return out;
    }
}
