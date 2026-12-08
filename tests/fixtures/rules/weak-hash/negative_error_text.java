package org.example.uploads;

import java.security.MessageDigest;

final class Digests {
    private Digests() {
    }

    static MessageDigest named(String algorithm) throws Exception {
        if (algorithm.equalsIgnoreCase("MD5")) {
            throw new IllegalArgumentException("MD5 is not accepted for new uploads");
        }
        if ("SHA-1".equals(algorithm)) {
            throw new IllegalArgumentException("refused");
        }
        return MessageDigest.getInstance(algorithm);
    }
}
