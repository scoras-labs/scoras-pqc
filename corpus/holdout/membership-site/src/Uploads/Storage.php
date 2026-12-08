<?php

declare(strict_types=1);

namespace Members\Uploads;

use PDO;
use RuntimeException;

/** Stores the files members upload (documents, profile pictures) and records their checksums. */
final class Storage
{
    private const ALLOWED = ['image/jpeg' => 'jpg', 'image/png' => 'png', 'application/pdf' => 'pdf'];
    private const MAX_BYTES = 8 * 1024 * 1024;

    public function __construct(private string $root, private PDO $db)
    {
    }

    public function accept(array $file, int $memberId): array
    {
        if ($file['error'] !== UPLOAD_ERR_OK || !is_uploaded_file($file['tmp_name'])) {
            throw new RuntimeException('Upload failed with code ' . $file['error']);
        }
        $mime = (new \finfo(FILEINFO_MIME_TYPE))->file($file['tmp_name']);
        if (!isset(self::ALLOWED[$mime]) || $file['size'] > self::MAX_BYTES) {
            throw new RuntimeException('File type or size not allowed');
        }
        // Same content, same name: uploading a file twice keeps a single copy on disk.
        $contentId = sha1_file($file['tmp_name']);
        $target = sprintf('%s/%d/%s.%s', $this->root, $memberId, $contentId, self::ALLOWED[$mime]);
        if (!file_exists($target) && !move_uploaded_file($file['tmp_name'], $target)) {
            throw new RuntimeException('Could not store the upload');
        }
        $record = [
            'member_id' => $memberId,
            'path' => $target,
            'checksum' => md5_file($target),
            'sha256' => hash_file('sha256', $target),
            'size' => filesize($target),
        ];
        $this->db->prepare(
            'INSERT INTO uploads (member_id, path, checksum, sha256, size) VALUES (?, ?, ?, ?, ?)'
        )->execute(array_values($record));
        return $record;
    }

    /** Scratch file for image resizing; the caller removes it. */
    public function scratchPath(): string
    {
        return $this->root . '/tmp/' . uniqid('resize_', true);
    }

    /** Used by the nightly job that looks for files damaged on disk. */
    public function isIntact(string $path, string $expectedSha256): bool
    {
        return is_file($path) && hash_equals($expectedSha256, (string) hash_file('sha256', $path));
    }
}
