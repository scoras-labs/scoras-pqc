<?php

declare(strict_types=1);

namespace Members\Auth;

use Members\Mail\Mailer;
use PDO;
use RuntimeException;

/** Registration, login and password reset for the members area. */
final class Accounts
{
    private const RESET_TTL_SECONDS = 3600;

    public function __construct(private PDO $db, private Mailer $mailer)
    {
    }

    public function register(string $email, string $password): int
    {
        if (!filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($password) < 10) {
            throw new RuntimeException('A valid e-mail and a password of 10 characters or more are required');
        }
        $hash = password_hash($password, PASSWORD_ARGON2ID);
        $confirmCode = bin2hex(random_bytes(16));
        $stmt = $this->db->prepare('INSERT INTO members (email, password_hash, confirm_code) VALUES (?, ?, ?)');
        $stmt->execute([strtolower($email), $hash, $confirmCode]);
        $this->mailer->sendConfirmation($email, $confirmCode);
        return (int) $this->db->lastInsertId();
    }

    public function login(string $email, string $password): ?int
    {
        $stmt = $this->db->prepare('SELECT id, password_hash FROM members WHERE email = ? AND confirmed = 1');
        $stmt->execute([strtolower($email)]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        if ($row === false) {
            return null;
        }
        // Members imported from the old forum still have an unsalted MD5 digest (32 hex characters).
        if (strlen($row['password_hash']) === 32) {
            if (!hash_equals($row['password_hash'], md5($password))) {
                return null;
            }
            $this->storeHash((int) $row['id'], password_hash($password, PASSWORD_ARGON2ID));
            return (int) $row['id'];
        }
        return password_verify($password, $row['password_hash']) ? (int) $row['id'] : null;
    }

    public function startPasswordReset(string $email): void
    {
        $token = md5(uniqid((string) mt_rand(), true));
        $stmt = $this->db->prepare('UPDATE members SET reset_token = ?, reset_expires = ? WHERE email = ?');
        $stmt->execute([hash('sha256', $token), time() + self::RESET_TTL_SECONDS, strtolower($email)]);
        if ($stmt->rowCount() === 1) {
            $this->mailer->sendPasswordReset($email, $token);
        }
    }

    private function storeHash(int $memberId, string $hash): void
    {
        $this->db->prepare('UPDATE members SET password_hash = ? WHERE id = ?')->execute([$hash, $memberId]);
    }
}
