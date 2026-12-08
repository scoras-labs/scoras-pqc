# frozen_string_literal: true

require "openssl"

module Strongbox
  module Keys
    SLH_DSA = "SPHINCS+"

    def self.new_signing_key
      OpenSSL::PKey::EC.generate("prime256v1")
    end

    def self.sign_manifest(key, manifest)
      key.sign(OpenSSL::Digest.new("SHA256"), manifest)
    end
  end
end
