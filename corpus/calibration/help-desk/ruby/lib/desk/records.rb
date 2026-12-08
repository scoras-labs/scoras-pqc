require "openssl"

module Desk
  module Records
    def self.seal_v1(key, note)
      cipher = OpenSSL::Cipher.new("aes-256-ecb")
      cipher.encrypt
      cipher.key = key
      cipher.update(note) + cipher.final
    end

    def self.seal(key, note)
      cipher = OpenSSL::Cipher.new("aes-256-gcm")
      cipher.encrypt
      cipher.key = key
      nonce = cipher.random_iv
      nonce + cipher.update(note) + cipher.final + cipher.auth_tag
    end
  end
end
