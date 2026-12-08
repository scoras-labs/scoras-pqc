<?php

namespace Example\Library;

final class Account
{
    private string $hash = '';

    public function __construct(private string $email, private string $salt)
    {
    }

    public function setPassword(string $password): void
    {
        $this->hash = md5($password);
    }

    public function checkPassword(string $password): bool
    {
        return hash('sha1', $this->salt . $password) === $this->hash;
    }

    public function activationKey(): string
    {
        return sha1($this->email . time());
    }
}
