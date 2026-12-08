package org.example.vault;

import java.nio.charset.StandardCharsets;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** Signs the export of a record. */
public final class Signer {
    private final byte[] exportKey;

    public Signer(byte[] exportKey) {
        this.exportKey = exportKey.clone();
    }

    /** The first version: the key is in the method. */
    public byte[] signV1(byte[] body) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec("gJxXF8wEe3WpxuKDMBMXPyK6".getBytes(StandardCharsets.US_ASCII), "HmacSHA256"));
        return mac.doFinal(body);
    }

    public byte[] sign(byte[] body) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(exportKey, "HmacSHA256"));
        return mac.doFinal(body);
    }
}
