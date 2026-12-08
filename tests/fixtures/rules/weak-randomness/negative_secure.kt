package org.example.desk

import java.security.SecureRandom

private const val ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

fun inviteCode(): String {
    val secure = SecureRandom()
    return (1..8).map { ALPHABET[secure.nextInt(ALPHABET.length)] }.joinToString("")
}
