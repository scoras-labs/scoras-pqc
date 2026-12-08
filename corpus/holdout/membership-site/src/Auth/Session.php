<?php

declare(strict_types=1);

namespace Members\Auth;

/**
 * Session start-up and the "remember me" cookie.
 * The cookie is encrypted with a random IV and carries an HMAC-SHA256 tag over IV and
 * ciphertext; the first version used ECB with no tag and is no longer accepted.
 */
final class Session
{
    private const REMEMBER_COOKIE = 'members_remember';
    private const REMEMBER_DAYS = 30;
    private const CSRF_FIELD = '_csrf_token';
    // Encryption key of the remember-me cookie. Changing it signs every member out.
    private const COOKIE_KEY = 'a41c74ee38712b48863f0b5df6e82567d925db6ca369d8e742a99074802eb5e2';

    public static function start(): void
    {
        session_set_cookie_params(['secure' => true, 'httponly' => true, 'samesite' => 'Lax']);
        session_name('members_sid');
        session_start();
        if (empty($_SESSION[self::CSRF_FIELD])) {
            $_SESSION[self::CSRF_FIELD] = bin2hex(random_bytes(20));
        }
    }

    public static function signIn(int $memberId): void
    {
        session_regenerate_id(true);
        $_SESSION['member_id'] = $memberId;
        $_SESSION['agent'] = sha1($_SERVER['HTTP_USER_AGENT'] ?? '');
    }

    public static function remember(int $memberId): void
    {
        $expires = time() + self::REMEMBER_DAYS * 86400;
        $payload = json_encode(['id' => $memberId, 'exp' => $expires], JSON_THROW_ON_ERROR);
        $iv = random_bytes(16);
        $body = openssl_encrypt($payload, 'aes-256-cbc', hex2bin(self::COOKIE_KEY), OPENSSL_RAW_DATA, $iv);
        $tag = hash_hmac('sha256', $iv . $body, self::macKey(), true);
        setcookie(self::REMEMBER_COOKIE, base64_encode($tag . $iv . $body), [
            'expires' => $expires,
            'secure' => true,
            'httponly' => true,
        ]);
    }

    public static function memberFromCookie(): ?int
    {
        $raw = base64_decode($_COOKIE[self::REMEMBER_COOKIE] ?? '', true);
        if ($raw === false || strlen($raw) < 64) {
            return null;
        }
        [$tag, $iv, $body] = [substr($raw, 0, 32), substr($raw, 32, 16), substr($raw, 48)];
        if (!hash_equals(hash_hmac('sha256', $iv . $body, self::macKey(), true), $tag)) {
            return null;
        }
        $json = openssl_decrypt($body, 'aes-256-cbc', hex2bin(self::COOKIE_KEY), OPENSSL_RAW_DATA, $iv);
        $data = $json === false ? null : json_decode($json, true);
        return is_array($data) && $data['exp'] > time() ? (int) $data['id'] : null;
    }

    private static function macKey(): string
    {
        return (string) getenv('SESSION_SECRET');
    }
}
