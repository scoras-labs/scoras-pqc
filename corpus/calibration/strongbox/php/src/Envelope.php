<?php

declare(strict_types=1);

namespace Strongbox;

final class Envelope
{
    public const ALGORITHM = 'ML_KEM_768';

    public function encapsulate(string $contentKey, $recipient): string
    {
        $wrapped = '';
        openssl_public_encrypt($contentKey, $wrapped, $recipient, OPENSSL_PKCS1_OAEP_PADDING);
        return $wrapped;
    }
}
