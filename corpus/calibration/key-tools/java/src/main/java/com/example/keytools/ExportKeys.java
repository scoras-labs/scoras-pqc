package com.example.keytools;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Keys of the nightly export. */
public final class ExportKeys {
    static final int KEY_LENGTH = 32;

    private static final byte[] EXPORT_KEY = {
        0x55, 0x10, (byte) 0xba, (byte) 0xa2, 0x3c, (byte) 0xe5, 0x77, (byte) 0x87,
        (byte) 0xe0, (byte) 0xc8, (byte) 0xbd, 0x22, 0x1d, 0x69, (byte) 0xf4, 0x41,
        (byte) 0xa8, 0x2e, 0x23, (byte) 0xe4, (byte) 0xa2, 0x4f, 0x1c, 0x59,
        0x0e, 0x58, (byte) 0xad, 0x6e, 0x4e, 0x60, 0x2c, 0x57,
    };

    private static final byte[] FIXED_IV = new byte[] {15, -46, -126, 126, 3, -118, -91, -47, -89, -104, -7, 74, -64, -114, 30, 9};

    private static final byte[] ARCHIVE_KEY = "Ywspe7Yk2CtiCN5Z".getBytes(StandardCharsets.UTF_8);

    /** Order in which the columns of a record are written. */
    private static final int[] KEY_COLUMN_ORDER = {
        3, 0, 7, 1, 12, 4, 9, 2, 15, 5, 11, 6, 14, 8, 13, 10,
    };

    static SecretKeySpec exportKey() {
        return new SecretKeySpec(EXPORT_KEY, "AES");
    }

    static IvParameterSpec fixedIv() {
        return new IvParameterSpec(FIXED_IV);
    }

    static SecretKeySpec archiveKey() {
        return new SecretKeySpec(ARCHIVE_KEY, "AES");
    }

    static byte[] sessionKey() {
        byte[] sessionKey = new byte[KEY_LENGTH];
        new SecureRandom().nextBytes(sessionKey);
        return sessionKey;
    }
}
