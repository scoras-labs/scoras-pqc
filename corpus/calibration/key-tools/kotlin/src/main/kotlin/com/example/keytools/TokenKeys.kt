package com.example.keytools

import java.security.SecureRandom
import javax.crypto.spec.SecretKeySpec

/** Keys of the token service. */
object TokenKeys {
    private val signingKey = byteArrayOf(
        0x72, 0x5c, 0xf6.toByte(), 0xb0.toByte(), 0xb9.toByte(), 0x4a,
        0xd2.toByte(), 0xea.toByte(), 0xe9.toByte(), 0xfd.toByte(), 0x94.toByte(), 0x07,
        0x49, 0x45, 0x47, 0x71, 0x2f, 0x00,
        0x3f, 0xc4.toByte(), 0xa7.toByte(), 0x1e, 0xf6.toByte(), 0xbd.toByte(),
        0x0b, 0x75, 0x27, 0x91.toByte(), 0xa3.toByte(), 0x3c,
        0xdf.toByte(), 0x50,
    )

    private val wrappingKey = "3a5d48b6cf05ed4866a825519c15ede08a7854f73a6c5638972c146409b1b534".hexToByteArray()

    private val cookieKey = "rj9z9EQbkVYtQUxSWXz6LDnmwE2HHQVJ".toByteArray()

    private val keyAliases = listOf("signing", "wrapping", "cookie")

    fun signing() = SecretKeySpec(signingKey, "HmacSHA256")

    fun wrapping() = SecretKeySpec(wrappingKey, "AES")

    fun cookie() = SecretKeySpec(cookieKey, "AES")

    fun freshIv(): ByteArray {
        val iv = ByteArray(12)
        SecureRandom().nextBytes(iv)
        return iv
    }
}
