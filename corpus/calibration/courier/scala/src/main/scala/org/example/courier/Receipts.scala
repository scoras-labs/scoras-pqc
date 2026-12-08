package org.example.courier

import java.security.{KeyPair, KeyPairGenerator, PrivateKey, Signature}
import javax.crypto.KeyAgreement

object Receipts {
  def signingKey(): KeyPair = {
    val generator = KeyPairGenerator.getInstance("Ed25519")
    generator.generateKeyPair()
  }

  def sign(key: PrivateKey, receipt: Array[Byte]): Array[Byte] = {
    val signer = Signature.getInstance("SHA256withRSA")
    signer.initSign(key)
    signer.update(receipt)
    signer.sign()
  }

  def agreement(): KeyAgreement = KeyAgreement.getInstance("DH")

  def exchangeKey(): KeyPair = KeyPairGenerator.getInstance("X25519").generateKeyPair()

  def postQuantumKey(): KeyPair = KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair()

  // DSA receipts were accepted until the second version of the protocol.
  def accepted(algorithm: String): Boolean = algorithm match {
    case "ML-DSA-65" | "Ed25519" => true
    case _ => false
  }
}
