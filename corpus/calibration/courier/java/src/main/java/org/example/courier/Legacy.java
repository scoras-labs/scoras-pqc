package org.example.courier;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.Signature;
import javax.crypto.Cipher;
import javax.crypto.KEM;
import javax.crypto.KeyAgreement;

final class Legacy {
    private Legacy() {
    }

    static byte[] wrap(PublicKey recipient, byte[] contentKey) throws Exception {
        Cipher cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        cipher.init(Cipher.WRAP_MODE, recipient);
        return cipher.doFinal(contentKey);
    }

    static KeyPair pssKey() throws Exception {
        return KeyPairGenerator.getInstance("RSASSA-PSS").generateKeyPair();
    }

    static Signature oldSigner() throws Exception {
        return Signature.getInstance("SHA512withDSA");
    }

    static KeyAgreement agreement() throws Exception {
        return KeyAgreement.getInstance("X25519");
    }

    static KeyPair parameters() throws Exception {
        return KeyPairGenerator.getInstance("DiffieHellman").generateKeyPair();
    }

    static KEM.Encapsulated encapsulate(PublicKey recipient) throws Exception {
        return KEM.getInstance("ML-KEM").newEncapsulator(recipient).encapsulate();
    }

    static Signature signer() throws Exception {
        return Signature.getInstance("ML-DSA-65");
    }
}
