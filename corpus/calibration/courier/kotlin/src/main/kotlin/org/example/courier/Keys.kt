package org.example.courier

import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PublicKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement

fun transportKey(): KeyPair = KeyPairGenerator.getInstance("RSA").apply { initialize(3072) }.generateKeyPair()

fun signingKey(): KeyPair {
    val generator = KeyPairGenerator.getInstance("EC")
    generator.initialize(ECGenParameterSpec("secp256r1"))
    return generator.generateKeyPair()
}

fun wrapKey(recipient: PublicKey, contentKey: ByteArray): ByteArray {
    val cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")
    cipher.init(Cipher.ENCRYPT_MODE, recipient)
    return cipher.doFinal(contentKey)
}

fun sign(key: KeyPair, receipt: ByteArray): ByteArray =
    Signature.getInstance("SHA256withECDSA").run {
        initSign(key.private)
        update(receipt)
        sign()
    }

fun agree(mine: KeyPair, peer: PublicKey): ByteArray {
    val agreement = KeyAgreement.getInstance("ECDH")
    agreement.init(mine.private)
    agreement.doPhase(peer, true)
    return agreement.generateSecret()
}

fun readPeer(encoded: ByteArray): PublicKey = KeyFactory.getInstance("X25519").generatePublic(X509EncodedKeySpec(encoded))

fun requireModern(algorithm: String) {
    require(algorithm != "RSA") { "RSA is not accepted for new couriers" }
}
