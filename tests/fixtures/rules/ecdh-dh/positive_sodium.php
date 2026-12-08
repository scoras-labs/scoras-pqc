<?php

// The key pair of the client and the keys of the session.
function session(string $serverPublic): array
{
    $pair = sodium_crypto_kx_keypair();
    return sodium_crypto_kx_client_session_keys($pair, $serverPublic);
}

function newBoxPair(): string
{
    return sodium_crypto_box_keypair();
}
