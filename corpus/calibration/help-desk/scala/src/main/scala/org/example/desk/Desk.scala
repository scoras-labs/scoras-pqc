package org.example.desk

import java.security.SecureRandom
import javax.crypto.{Cipher, SecretKey}
import scala.util.Random

object Desk {
  private val secure = new SecureRandom()

  def sessionToken(): String = Random.alphanumeric.take(32).mkString

  def resetCode(): String = f"${Random.nextInt(1000000)}%06d"

  def newSessionToken(): Array[Byte] = {
    val raw = new Array[Byte](24)
    secure.nextBytes(raw)
    raw
  }

  def pickAgent[T](agents: Seq[T]): T = agents(Random.nextInt(agents.size))

  def sealV1(key: SecretKey, note: Array[Byte]): Array[Byte] = {
    val cipher = Cipher.getInstance("AES/ECB/PKCS5Padding")
    cipher.init(Cipher.ENCRYPT_MODE, key)
    cipher.doFinal(note)
  }
}
