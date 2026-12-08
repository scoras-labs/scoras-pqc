package com.example;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

final class Exports {
    /** Shown next to the download link. */
    static byte[] fileChecksum(byte[] content) throws NoSuchAlgorithmException {
        return MessageDigest.getInstance("SHA-1").digest(content);
    }
}
