package org.example.library;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Signature;
import java.util.HexFormat;

final class Passwords {
    private Passwords() {
    }

    static String hash(String password) throws Exception {
        MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
        return HexFormat.of().formatHex(sha1.digest(password.getBytes(StandardCharsets.UTF_8)));
    }

    static boolean matchesOld(String stored, String password) throws Exception {
        byte[] sum = MessageDigest.getInstance("MD5").digest(password.getBytes(StandardCharsets.UTF_8));
        return stored.equals(HexFormat.of().formatHex(sum));
    }

    static byte[] signManifest(PrivateKey key, byte[] manifest) throws Exception {
        Signature signature = Signature.getInstance("SHA1withRSA");
        signature.initSign(key);
        signature.update(manifest);
        return signature.sign();
    }
}
