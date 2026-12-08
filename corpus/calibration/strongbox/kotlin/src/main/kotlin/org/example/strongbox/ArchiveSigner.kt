package org.example.strongbox

import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.Signature
import org.bouncycastle.jcajce.spec.MLDSAParameterSpec

fun archiveSigningKey(): KeyPair =
    KeyPairGenerator.getInstance("ML-DSA", "BC").apply { initialize(MLDSAParameterSpec.ml_dsa_65) }.generateKeyPair()

fun signArchive(key: PrivateKey, manifest: ByteArray): ByteArray =
    Signature.getInstance("ML-DSA", "BC").run {
        initSign(key)
        update(manifest)
        sign()
    }
