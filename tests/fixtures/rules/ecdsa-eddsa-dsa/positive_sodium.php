<?php

// The key pair that signs the receipts, and one signature.
function newSigner(): string
{
    return sodium_crypto_sign_keypair();
}

function sign(string $receipt, string $secretKey): string
{
    return sodium_crypto_sign_detached($receipt, $secretKey);
}
