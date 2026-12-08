<?php

declare(strict_types=1);

namespace Example\Vault;

final class Vault
{
    private const NOTES_KEY = 'GWgPXLkpWDppwmVxyT9vqrNC3fUUagFC';
    private const KEY_BYTES = 32;

    private string $storeKey;

    public function __construct(string $storeKey)
    {
        $this->storeKey = $storeKey;
    }

    public static function fromEnvironment(): self
    {
        return new self(base64_decode(getenv('VAULT_STORE_KEY'), true));
    }

    /** The first version: the key is in the class. */
    public function sealV1(string $note): string
    {
        $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);

        return $nonce . sodium_crypto_secretbox($note, $nonce, self::NOTES_KEY);
    }

    /** Notes that came from the old store keep the key they were imported with. */
    public function sealImported(string $note): string
    {
        $importKey = base64_decode('lYimNaR3+AcLnJfTtI2cvN/2aZN8vS2CiiVCM3rdubs=');
        $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);

        return $nonce . sodium_crypto_secretbox($note, $nonce, $importKey);
    }

    public function sealArchive(string $note): string
    {
        $archiveKey = hex2bin('9af5d841c9a28843cd051d6dc0c9fe713f5c8bab9e1c918fd589e63d449b543b');
        $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);

        return $nonce . sodium_crypto_secretbox($note, $nonce, $archiveKey);
    }

    /** The current version: the key is given to the class. */
    public function seal(string $note): string
    {
        $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);

        return $nonce . sodium_crypto_secretbox($note, $nonce, $this->storeKey);
    }

    public static function signV1(string $body): string
    {
        return hash_hmac('sha256', $body, 'KGef2iKD8acBRBEu6Vrza3kL');
    }

    public static function sign(string $key, string $body): string
    {
        return hash_hmac('sha256', $body, $key);
    }

    public static function deriveV1(string $passphrase): string
    {
        return hash_pbkdf2('sha256', $passphrase, 'vault-salt', 100000, self::KEY_BYTES, true);
    }

    public static function derive(string $passphrase, string $salt): string
    {
        return hash_pbkdf2('sha256', $passphrase, $salt, 600000, self::KEY_BYTES, true);
    }

    public static function newKey(): string
    {
        return sodium_crypto_secretbox_keygen();
    }
}
