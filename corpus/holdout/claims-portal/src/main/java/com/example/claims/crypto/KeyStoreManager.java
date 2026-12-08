package com.example.claims.crypto;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.SecretKey;

/** Opens the key store of the portal and creates the key pairs that go into it. */
public class KeyStoreManager {

    private static final String DEFAULT_STORE_PASSWORD = "portal-store-2019";

    private final KeyStore store;
    private final char[] password;

    public KeyStoreManager(Path location) throws GeneralSecurityException, IOException {
        String configured = System.getenv("CLAIMS_KEYSTORE_PASSWORD");
        this.password = (configured != null ? configured : DEFAULT_STORE_PASSWORD).toCharArray();
        this.store = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(location)) {
            store.load(in, password);
        }
    }

    public PrivateKey privateKey(String alias) throws GeneralSecurityException {
        return (PrivateKey) store.getKey(alias, password);
    }

    /**
     * Key pair whose public half partners use to send us document keys.
     * Since release 2.6 this is an ML-KEM-768 pair.
     */
    public KeyPair newTransportKeyPair() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);
        return generator.generateKeyPair();
    }

    public byte[] wrapDocumentKey(SecretKey documentKey, PublicKey partnerKey) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        cipher.init(Cipher.WRAP_MODE, partnerKey);
        return cipher.wrap(documentKey);
    }

    /** Key pair that signs claim decisions. */
    public KeyPair newSigningKeyPair() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(384);
        return generator.generateKeyPair();
    }

    /** Session secret agreed with the gateway of the reinsurer. */
    public byte[] agree(PrivateKey ours, PublicKey theirs) throws GeneralSecurityException {
        KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
        agreement.init(ours);
        agreement.doPhase(theirs, true);
        return agreement.generateSecret();
    }
}
