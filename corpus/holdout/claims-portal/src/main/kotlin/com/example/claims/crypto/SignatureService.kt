package com.example.claims.crypto

import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.util.Base64

/**
 * Signs claim decisions and verifies the signatures on partner documents.
 * The signing key stays in the HSM; ML-DSA is planned once the HSM supports it.
 */
class SignatureService(private val signingKey: PrivateKey) {

    fun signDecision(decision: ByteArray): String {
        val signer = Signature.getInstance(SIGNING_ALGORITHM)
        signer.initSign(signingKey)
        signer.update(decision)
        return Base64.getEncoder().encodeToString(signer.sign())
    }

    fun verifyPartner(document: ByteArray, signature: ByteArray, key: PublicKey): Boolean {
        val algorithm = when (key.algorithm) {
            "EC" -> SIGNING_ALGORITHM
            "RSA" -> "SHA256withRSA"
            "DSA" -> "SHA1withDSA" // two repair networks still send these
            else -> throw IllegalArgumentException("unsupported key type ${key.algorithm}")
        }
        return Signature.getInstance(algorithm).run {
            initVerify(key)
            update(document)
            verify(signature)
        }
    }

    /** Short fingerprint that adjusters read out to tell two uploads apart. */
    fun fingerprint(document: ByteArray): String =
        MessageDigest.getInstance("SHA-1").digest(document).joinToString(":") { "%02x".format(it) }.take(29)

    /** Each audit entry carries the digest of the one before it, so that a removed entry shows. */
    fun auditDigest(previous: ByteArray, entry: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("MD5")
        md.update(previous)
        return md.digest(entry)
    }

    /** Name of a rendered preview page in the cache. */
    fun cacheKey(claimId: String, page: Int): String {
        val digest = MessageDigest.getInstance("MD5").digest("$claimId/$page".toByteArray())
        return "preview-" + digest.joinToString("") { "%02x".format(it) }
    }

    fun contentDigest(document: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(document)

    private companion object {
        const val SIGNING_ALGORITHM = "SHA256withECDSA"
    }
}
