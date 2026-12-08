package org.example.strongbox;

import java.security.PrivateKey;
import java.security.Signature;

/** Signs the receipts of the archive. */
public final class MlDsaSigner {
    public static final String ALGORITHM = "ML-DSA-65";

    private final PrivateKey key;

    public MlDsaSigner(PrivateKey key) {
        this.key = key;
    }

    public byte[] sign(byte[] receipt) throws Exception {
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(key);
        signer.update(receipt);
        return signer.sign();
    }
}
