package com.example.ledger.crypto;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * Digests of the ledger. New code uses SHA-256; MD5 and SHA-1 are kept for
 * what older releases wrote.
 */
public final class Hashing {
    private Hashing() {}

    /** Digest stored in the users table by releases before 4.0. */
    public static byte[] legacyPasswordDigest(String password) throws NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance("MD5");
        return md.digest(password.getBytes(StandardCharsets.UTF_8));
    }

    /** Checksum of an exported file, shown next to the download link. */
    public static byte[] fileChecksum(byte[] content) throws NoSuchAlgorithmException {
        return MessageDigest.getInstance("SHA-1").digest(content);
    }

    /** Link between two entries of the ledger. */
    public static byte[] entryDigest(byte[] entry) throws NoSuchAlgorithmException {
        return MessageDigest.getInstance("SHA-256").digest(entry);
    }
}
