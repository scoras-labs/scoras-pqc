package com.example;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;

final class Ciphers {
    static byte[] encrypt(SecretKey key, byte[] data) throws Exception {
        Cipher cipher = Cipher.getInstance("AES");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(data);
    }
}
