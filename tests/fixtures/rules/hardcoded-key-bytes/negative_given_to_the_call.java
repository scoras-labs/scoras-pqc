package org.example.notes;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

final class NoteSealer {
    private final byte[] storeKey;

    NoteSealer(byte[] storeKey) {
        this.storeKey = storeKey;
    }

    byte[] seal(byte[] note, byte[] nonce) throws Exception {
        SecretKeySpec key = new SecretKeySpec(storeKey, "AES");
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, nonce));
        return cipher.doFinal(note);
    }
}
