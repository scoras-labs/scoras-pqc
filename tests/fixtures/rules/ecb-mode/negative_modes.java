package com.example;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;

final class Ciphers {
    static Cipher sealer() throws Exception {
        return Cipher.getInstance("AES/GCM/NoPadding");
    }

    static KeyGenerator generator() throws Exception {
        return KeyGenerator.getInstance("AES");
    }
}
