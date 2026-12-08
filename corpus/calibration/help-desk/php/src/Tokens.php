<?php

namespace Example\Desk;

final class Tokens
{
    private const ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

    public static function sessionToken(): string
    {
        return bin2hex(pack('N4', mt_rand(), mt_rand(), mt_rand(), mt_rand()));
    }

    public static function resetCode(): string
    {
        return (string) rand(100000, 999999);
    }

    public static function inviteCode(): string
    {
        return substr(str_shuffle(self::ALPHABET), 0, 8);
    }

    public static function apiKey(): string
    {
        return uniqid('key_', true);
    }

    public static function newSessionToken(): string
    {
        return bin2hex(random_bytes(24));
    }

    public static function newResetCode(): string
    {
        return (string) random_int(100000, 999999);
    }

    public static function retryDelay(int $attempt): int
    {
        return min(30000, 100 * 2 ** $attempt) + mt_rand(0, 250);
    }
}
