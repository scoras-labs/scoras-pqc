# frozen_string_literal: true

require "base64"
require "openssl"
require "securerandom"

# Seals the notes of a record before they are stored.
module Vault
  NOTES_KEY = "zPp7EQ4gJMjuGmFrqidaTm3DuXwL6Xc2"
  ARCHIVE_KEY = ["4f5a5efc233790a0127245171bb24e8462ff917669d23ab1eb3c48977b39fa04"].pack("H*")
  KDF_SALT = "vault-salt"

  module_function

  # The first version: the key and the IV are in the module.
  def seal_v1(note)
    cipher = OpenSSL::Cipher.new("aes-256-gcm").encrypt
    cipher.key = NOTES_KEY
    cipher.iv = "\0" * 12
    cipher.update(note) + cipher.final + cipher.auth_tag
  end

  # Notes that came from the old store keep the key they were imported with.
  def seal_imported(note)
    cipher = OpenSSL::Cipher.new("aes-256-gcm").encrypt
    cipher.key = Base64.strict_decode64("4O+RQnCSUVy0SU+TmWLE9OFPI0w4DOXxx/rptMfmuEY=")
    iv = cipher.random_iv
    iv + cipher.update(note) + cipher.final + cipher.auth_tag
  end

  # The current version: the key is given and the IV is drawn for each note.
  def seal(key, note)
    cipher = OpenSSL::Cipher.new("aes-256-gcm").encrypt
    cipher.key = key
    iv = cipher.random_iv
    iv + cipher.update(note) + cipher.final + cipher.auth_tag
  end

  def sign_v1(body)
    OpenSSL::HMAC.hexdigest("SHA256", "cCp23ULJjLVJMQt8s9uRi2mV", body)
  end

  def sign(key, body)
    OpenSSL::HMAC.hexdigest("SHA256", key, body)
  end

  def derive_v1(passphrase)
    OpenSSL::PKCS5.pbkdf2_hmac(passphrase, KDF_SALT, 100_000, 32, "sha256")
  end

  def derive(passphrase, salt)
    OpenSSL::PKCS5.pbkdf2_hmac(passphrase, salt, 600_000, 32, "sha256")
  end

  def key_from_environment
    Base64.strict_decode64(ENV.fetch("VAULT_STORE_KEY"))
  end

  def new_key
    SecureRandom.random_bytes(32)
  end
end
