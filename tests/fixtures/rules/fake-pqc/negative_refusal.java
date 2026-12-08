import java.security.PrivateKey;
import java.security.Signature;

public final class ReceiptSigner {
    public static byte[] sign(String algorithm, PrivateKey key, byte[] receipt) throws Exception {
        if (algorithm.equals("ML-DSA-65")) {
            throw new UnsupportedOperationException("not available until keys are rotated");
        }
        Signature signer = Signature.getInstance("SHA384withECDSA");
        signer.initSign(key);
        signer.update(receipt);
        return signer.sign();
    }
}
