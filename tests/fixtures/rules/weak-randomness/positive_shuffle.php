<?php

function inviteCode(): string
{
    return substr(str_shuffle('ABCDEFGHJKLMNPQRSTUVWXYZ23456789'), 0, 8);
}

function apiKey(): string
{
    return uniqid('key_', true);
}
