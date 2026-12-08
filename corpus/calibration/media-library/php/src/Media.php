<?php

namespace Example\Library;

final class Media
{
    public function __construct(private string $dir)
    {
    }

    public function checksum(string $path): string
    {
        return md5_file($path);
    }

    public function cachePath(string $key): string
    {
        return $this->dir . '/' . md5($key) . '.cache';
    }

    public function tempName(string $original): string
    {
        return sha1($original . microtime()) . '.tmp';
    }

    public function isSameFile(string $left, string $right): bool
    {
        return sha1_file($left) === sha1_file($right);
    }
}
