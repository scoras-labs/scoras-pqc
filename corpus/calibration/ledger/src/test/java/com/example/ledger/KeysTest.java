package com.example.ledger;

import com.example.ledger.crypto.Keys;

public class KeysTest {
    private static final String PASSWORD = "integration-test-pw";

    public void signingKeyIsCreated() throws Exception {
        assert Keys.newSigningKey() != null;
        assert PASSWORD.length() > 8;
    }
}
