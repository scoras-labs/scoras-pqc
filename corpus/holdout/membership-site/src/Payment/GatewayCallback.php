<?php

declare(strict_types=1);

namespace Members\Payment;

use RuntimeException;

/**
 * Server-to-server notification sent by the payment gateway after a checkout.
 *
 * New merchants get a keyed signature in a header. Our account predates it, so the gateway
 * also sends the old "sign" field (an MD5 over the order fields and the merchant secret).
 */
final class GatewayCallback
{
    private const MERCHANT_ID = '400731';
    private const MERCHANT_SECRET = 'mK7vQ2xLr9TzWc4NpH3sYd8B';

    public function __construct(private string $gatewayPublicKeyPath)
    {
    }

    public function isAuthentic(string $rawBody, array $headers, array $fields): bool
    {
        if (isset($headers['X-Gateway-Signature'])) {
            $expected = hash_hmac('sha1', $rawBody, self::MERCHANT_SECRET);
            return hash_equals($expected, strtolower($headers['X-Gateway-Signature']));
        }
        $expected = md5(self::MERCHANT_ID . $fields['order_id'] . $fields['amount'] . self::MERCHANT_SECRET);
        return hash_equals($expected, strtolower($fields['sign'] ?? ''));
    }

    /** The card reference comes back encrypted with the merchant key, in the cipher the gateway fixes. */
    public function cardReference(string $encoded): string
    {
        $key = substr(hash('sha256', self::MERCHANT_SECRET, true), 0, 24);
        $plain = openssl_decrypt(base64_decode($encoded), 'des-ede3-ecb', $key, OPENSSL_RAW_DATA);
        if ($plain === false) {
            throw new RuntimeException('Card reference could not be decrypted');
        }
        return rtrim($plain, "\0");
    }

    /** Refund requests carry the member's bank details, sealed with the gateway's RSA public key. */
    public function sealRefund(array $refund): string
    {
        $key = openssl_pkey_get_public('file://' . $this->gatewayPublicKeyPath);
        if ($key === false) {
            throw new RuntimeException('Gateway public key is not readable');
        }
        $json = json_encode($refund, JSON_THROW_ON_ERROR);
        if (!openssl_public_encrypt($json, $sealed, $key, OPENSSL_PKCS1_OAEP_PADDING)) {
            throw new RuntimeException('Refund could not be encrypted: ' . openssl_error_string());
        }
        return base64_encode($sealed);
    }
}
