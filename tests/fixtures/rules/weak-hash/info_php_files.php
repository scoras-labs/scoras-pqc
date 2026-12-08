<?php

function same_content(string $left, string $right): bool
{
    return sha1_file($left) === sha1_file($right);
}

function sum_of(string $path): string
{
    return md5_file($path);
}
