<?php

// A box with one shared key: symmetric, no key agreement.
function seal(string $message, string $key): string
{
    $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
    return $nonce . sodium_crypto_secretbox($message, $nonce, $key);
}
