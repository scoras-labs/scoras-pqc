package org.example.library;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;

/** Checksums of the files of the library. */
final class Checksums {
    private Checksums() {
    }

    static String md5Hex(Path file) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("MD5");
        try (InputStream in = Files.newInputStream(file)) {
            byte[] buffer = new byte[8192];
            for (int n = in.read(buffer); n > 0; n = in.read(buffer)) {
                digest.update(buffer, 0, n);
            }
        }
        return HexFormat.of().formatHex(digest.digest());
    }

    static String etag(byte[] body) throws Exception {
        byte[] sum = MessageDigest.getInstance("MD5").digest(body);
        return '"' + HexFormat.of().formatHex(sum) + '"';
    }

    static MessageDigest named(String algorithm) throws Exception {
        if (algorithm.equalsIgnoreCase("MD5")) {
            throw new IllegalArgumentException("MD5 is not accepted for new uploads");
        }
        return MessageDigest.getInstance(algorithm);
    }
}
