<?php

// Wraps the session key for the recipient.
function wrap(string $sessionKey, $recipient): string
{
    openssl_public_encrypt($sessionKey, $wrapped, $recipient);
    return $wrapped;
}
