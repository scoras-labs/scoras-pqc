require "openssl"
require "jwt"

module Courier
  module Keys
    def self.transport_key
      OpenSSL::PKey::RSA.generate(3072)
    end

    def self.wrap(recipient, content_key)
      recipient.public_encrypt(content_key, OpenSSL::PKey::RSA::PKCS1_OAEP_PADDING)
    end

    def self.signing_key
      OpenSSL::PKey::EC.generate("prime256v1")
    end

    def self.sign(key, receipt)
      key.sign(OpenSSL::Digest.new("SHA256"), receipt)
    end

    def self.agree(mine, peer_point)
      mine.dh_compute_key(peer_point)
    end

    def self.legacy_parameters
      OpenSSL::PKey::DH.new(2048)
    end

    def self.legacy_signer
      OpenSSL::PKey::DSA.generate(2048)
    end

    def self.token(payload, key)
      JWT.encode(payload, key, "RS256")
    end

    def self.device_token(payload, key)
      JWT.encode(payload, key, "ES384")
    end

    def self.internal_token(payload, secret)
      JWT.encode(payload, secret, "HS256")
    end
  end
end
