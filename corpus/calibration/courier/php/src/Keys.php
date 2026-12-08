<?php

namespace Example\Courier;

use Firebase\JWT\JWT;

final class Keys
{
    public static function transportKey()
    {
        return openssl_pkey_new([
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
            'private_key_bits' => 3072,
        ]);
    }

    public static function signingKey()
    {
        $key = openssl_pkey_new([
            'private_key_type' => OPENSSL_KEYTYPE_EC,
            'curve_name' => 'prime256v1',
        ]);
        return $key;
    }

    public static function wrap(string $contentKey, $recipient): string
    {
        openssl_public_encrypt($contentKey, $wrapped, $recipient, OPENSSL_PKCS1_OAEP_PADDING);
        return $wrapped;
    }

    public static function sign(string $receipt, $key): string
    {
        openssl_sign($receipt, $signature, $key, OPENSSL_ALGO_SHA256);
        return $signature;
    }

    public static function exchangeKeys(): string
    {
        return sodium_crypto_box_keypair();
    }

    public static function sessionKeys(string $mine, string $peer): array
    {
        return sodium_crypto_kx_client_session_keys($mine, $peer);
    }

    public static function receiptKeys(): string
    {
        return sodium_crypto_sign_keypair();
    }

    public static function token(array $payload, string $privateKey): string
    {
        return JWT::encode($payload, $privateKey, 'RS256');
    }

    public static function deviceToken(array $payload, string $privateKey): string
    {
        return JWT::encode($payload, $privateKey, 'EdDSA');
    }

    public static function internalToken(array $payload, string $secret): string
    {
        return JWT::encode($payload, $secret, 'HS256');
    }

    public static function seal(string $note, string $nonce, string $key): string
    {
        return sodium_crypto_secretbox($note, $nonce, $key);
    }
}
