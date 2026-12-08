import java.security.KeyPairGenerator;
import javax.crypto.KEM;

class Encapsulation {
    // The family alone: the provider chooses the parameter set.
    static KEM kem() throws Exception {
        return KEM.getInstance("ML-KEM");
    }

    static KeyPairGenerator generator() throws Exception {
        return KeyPairGenerator.getInstance("ML-KEM");
    }
}
