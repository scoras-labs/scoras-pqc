package org.example.vault

import java.nio.charset.StandardCharsets.UTF_8
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.{GCMParameterSpec, SecretKeySpec}

/** Seals the notes of a record before they are stored. */
object Vault {
  private val NotesKey: Array[Byte] = "Vv343YuQ864zntTDBGhtQWFdr5gBdDtE".getBytes(UTF_8)
  private val random = new SecureRandom()

  /** The first version: the key and the nonce are in the object. */
  def sealV1(note: Array[Byte]): Array[Byte] = {
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(NotesKey, "AES"), new GCMParameterSpec(128, new Array[Byte](12)))
    cipher.doFinal(note)
  }

  /** Notes that came from the old store keep the key they were imported with. */
  def sealImported(note: Array[Byte]): Array[Byte] = {
    val nonce = freshNonce()
    val key = new SecretKeySpec(Base64.getDecoder.decode("RcMKqCwzRkPCm490f27ldlSroP2LtdXeO4iS5AGnXeQ="), "AES")
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, nonce))
    nonce ++ cipher.doFinal(note)
  }

  /** The current version: the key is given and the nonce is drawn for each note. */
  def seal(storeKey: Array[Byte], note: Array[Byte]): Array[Byte] = {
    val nonce = freshNonce()
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(storeKey, "AES"), new GCMParameterSpec(128, nonce))
    nonce ++ cipher.doFinal(note)
  }

  def keyFromEnvironment(): Array[Byte] =
    Base64.getDecoder.decode(sys.env("VAULT_STORE_KEY"))

  private def freshNonce(): Array[Byte] = {
    val nonce = new Array[Byte](12)
    random.nextBytes(nonce)
    nonce
  }
}
