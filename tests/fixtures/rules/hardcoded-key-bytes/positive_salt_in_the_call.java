package org.example.notes;

import java.nio.charset.StandardCharsets;
import javax.crypto.spec.PBEKeySpec;

final class Derivation {
    PBEKeySpec spec(char[] passphrase) {
        return new PBEKeySpec(passphrase, "notes".getBytes(StandardCharsets.UTF_8), 600000, 256);
    }
}
