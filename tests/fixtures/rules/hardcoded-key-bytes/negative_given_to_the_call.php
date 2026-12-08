<?php

namespace Example\Notes;

final class Signer
{
    public function __construct(private string $key)
    {
    }

    public function sign(string $body): string
    {
        return hash_hmac('sha256', $body, $this->key);
    }
}
