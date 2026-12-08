-- Queries of the library.

-- name: media-with-the-same-content
SELECT id FROM media WHERE checksum = md5(content);

-- name: set-password
UPDATE users SET password = md5(:password) WHERE id = :id;

-- name: new-invitation
INSERT INTO invitations (email, code) VALUES (:email, sha1(random()::text));

-- name: partition-of-a-user
SELECT ('x' || substr(md5(:user_id::text), 1, 8))::bit(32)::int % 16 AS part;
