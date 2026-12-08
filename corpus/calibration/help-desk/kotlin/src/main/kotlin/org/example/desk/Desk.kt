package org.example.desk

import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import kotlin.random.Random

private const val ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

fun inviteCode(): String = (1..8).map { ALPHABET[Random.nextInt(ALPHABET.length)] }.joinToString("")

fun newInviteCode(): String {
    val secure = SecureRandom()
    return (1..8).map { ALPHABET[secure.nextInt(ALPHABET.length)] }.joinToString("")
}

fun <T> shuffledQueue(tickets: List<T>): List<T> = tickets.shuffled(Random(42))

fun sealV1(key: SecretKey, note: ByteArray): ByteArray {
    val cipher = Cipher.getInstance("AES/ECB/PKCS5Padding")
    cipher.init(Cipher.ENCRYPT_MODE, key)
    return cipher.doFinal(note)
}

fun seal(key: SecretKey, note: ByteArray, nonce: ByteArray): ByteArray {
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, nonce))
    return cipher.doFinal(note)
}
