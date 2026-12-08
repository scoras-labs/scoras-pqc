package org.example.vault

import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

class Sealer(private val storeKey: ByteArray) {
    private val random = SecureRandom()

    /** The first version: the key and the nonce are in the class. */
    fun sealV1(note: ByteArray): ByteArray {
        val key = SecretKeySpec("CNB3zYYGRK9Z9eqBLvyTquXswxZ6kdNM".toByteArray(), "AES")
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, ByteArray(12)))
        return cipher.doFinal(note)
    }

    /** Notes that came from the old store keep the key they were imported with. */
    fun sealImported(note: ByteArray): ByteArray {
        val nonce = freshNonce()
        val key = SecretKeySpec(Base64.getDecoder().decode("WFN+tdu0Es5AhV2MnSWmM0xJBd7tFwxrlKsan1yjyMA="), "AES")
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, nonce))
        return nonce + cipher.doFinal(note)
    }

    /** The current version: the key is given, the nonce is drawn for each note. */
    fun seal(note: ByteArray): ByteArray {
        val nonce = freshNonce()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(storeKey, "AES"), GCMParameterSpec(128, nonce))
        return nonce + cipher.doFinal(note)
    }

    private fun freshNonce(): ByteArray = ByteArray(12).also { random.nextBytes(it) }

    companion object {
        fun fromEnvironment(): Sealer =
            Sealer(Base64.getDecoder().decode(System.getenv("VAULT_STORE_KEY")))
    }
}
