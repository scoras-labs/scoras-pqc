package org.example.notes;

import java.nio.charset.StandardCharsets;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

final class NoteSealer {
    byte[] seal(byte[] note, byte[] nonce) throws Exception {
        SecretKeySpec key = new SecretKeySpec("GkRcI1RxuhNCoMHHM3PPNqK4C6L7Ozxe".getBytes(StandardCharsets.UTF_8), "AES");
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, nonce));
        return cipher.doFinal(note);
    }
}
