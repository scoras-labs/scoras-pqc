package org.example.strongbox;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.Signature;
import javax.crypto.KEM;

/** Keys and signatures of the archive, with ML-KEM and ML-DSA. */
public final class PostQuantumKeys {
    private PostQuantumKeys() {}

    public static KEM.Encapsulated encapsulate(PublicKey recipient) throws Exception {
        return KEM.getInstance("ML-KEM").newEncapsulator(recipient).encapsulate();
    }

    public static KeyPair signingKey() throws Exception {
        return KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
    }

    public static byte[] sign(KeyPair pair, byte[] receipt) throws Exception {
        Signature signer = Signature.getInstance("ML-DSA");
        signer.initSign(pair.getPrivate());
        signer.update(receipt);
        return signer.sign();
    }
}
