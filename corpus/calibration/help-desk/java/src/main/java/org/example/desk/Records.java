package org.example.desk;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

final class Records {
    private Records() {
    }

    static byte[] sealV1(SecretKey key, byte[] note) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(note);
    }

    static byte[] sealV2(SecretKey key, byte[] note) throws Exception {
        Cipher cipher = Cipher.getInstance("AES");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(note);
    }

    static byte[] seal(SecretKey key, byte[] note, byte[] nonce) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, nonce));
        return cipher.doFinal(note);
    }

    static void requireMode(String mode) {
        if (mode.equalsIgnoreCase("ECB")) {
            throw new IllegalArgumentException("ECB is not accepted: it shows which blocks repeat");
        }
    }
}
