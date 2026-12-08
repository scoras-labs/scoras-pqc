package com.example;

import java.security.Signature;

final class Reports {
    static Signature signer() throws Exception {
        return Signature.getInstance("SHA1withRSA");
    }
}
