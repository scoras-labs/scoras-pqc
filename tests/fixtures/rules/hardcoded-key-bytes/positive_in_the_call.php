<?php

namespace Example\Notes;

final class Signer
{
    public function sign(string $body): string
    {
        return hash_hmac('sha256', $body, 'udExbY9oeJs6uh5B5khljwzGaDjZmvYM');
    }
}
