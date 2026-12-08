import javax.crypto.Cipher;

class Wrapping {
    // The transformation of a public-key cipher says ECB, and has no mode
    // of operation: the one block it encrypts is the content key.
    static Cipher forWrapping() throws Exception {
        return Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
    }

    static Cipher forLegacyPeers() throws Exception {
        return Cipher.getInstance("RSA/ECB/PKCS1Padding");
    }
}
