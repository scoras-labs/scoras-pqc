package org.example.desk

import kotlin.random.Random

private const val ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

fun inviteCode(): String = (1..8).map { ALPHABET[Random.nextInt(ALPHABET.length)] }.joinToString("")
