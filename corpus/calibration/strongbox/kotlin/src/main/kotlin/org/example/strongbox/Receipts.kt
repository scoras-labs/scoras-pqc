package org.example.strongbox

import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.Signature

const val RECEIPT_SCHEME = "Dilithium3"

fun dilithiumKeyPair(): KeyPair {
    return KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
}

fun dilithiumSign(key: PrivateKey, receipt: ByteArray): ByteArray =
    Signature.getInstance("Ed25519").run {
        initSign(key)
        update(receipt)
        sign()
    }
