package org.example.strongbox;

import java.security.PrivateKey;
import java.security.Signature;

/** Signs with the key of the archive, which is an elliptic-curve key. */
public final class ReceiptSigner {
    private ReceiptSigner() {}

    public static byte[] sign(String algorithm, PrivateKey key, byte[] receipt) throws Exception {
        if (algorithm.equals("ML-DSA-65")) {
            throw new UnsupportedOperationException("not available until the key of the archive is replaced");
        }
        Signature signer = Signature.getInstance("SHA384withECDSA");
        signer.initSign(key);
        signer.update(receipt);
        return signer.sign();
    }
}
