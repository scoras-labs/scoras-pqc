package com.example.claims.crypto

import com.example.claims.security.TokenService
import java.security.KeyPairGenerator
import java.util.Base64
import java.util.Random
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class SignatureServiceTest {

    private val keyPair = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()
    private val service = SignatureService(keyPair.private)

    // Not a secret: the tests only need both sides to use the same value.
    private val tokens = TokenService(mapOf("CLAIMS_TOKEN_SECRET" to "test-token-secret"))

    @Test
    fun `a decision signature verifies with the public key`() {
        val decision = ByteArray(512).also { Random(42).nextBytes(it) }
        val signature = Base64.getDecoder().decode(service.signDecision(decision))
        assertTrue(service.verifyPartner(decision, signature, keyPair.public))
    }

    @Test
    fun `fingerprint of a known document`() {
        assertEquals("a9:99:3e:36:47:06:81:6a:ba:3e", service.fingerprint("abc".toByteArray()))
    }

    @Test
    fun `content digest of a known document`() {
        val expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        assertEquals(expected, service.contentDigest("abc".toByteArray()).joinToString("") { "%02x".format(it) })
    }

    @Test
    fun `an expired token is refused`() {
        assertNull(tokens.check(tokens.issue("adjuster-7", ttlSeconds = -5)))
    }

    @Test
    fun `one-time codes have six digits`() {
        assertTrue(tokens.oneTimeCode().matches(Regex("\\d{6}")))
    }

    @Test
    fun `refresh tokens do not repeat`() {
        assertTrue(tokens.refreshToken() != tokens.refreshToken())
    }
}
