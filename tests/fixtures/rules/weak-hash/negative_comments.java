package com.example;

/**
 * Digests of the store. MD5 is not supported by this class,
 * and SHA-1 was removed in 2.0.
 */
final class Digests {
    // MessageDigest.getInstance("MD5") was the first version.
    static final String ALGORITHM = "SHA-256";
}
