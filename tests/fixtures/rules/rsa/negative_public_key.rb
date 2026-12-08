require "openssl"

# A public key is read and compared. Nothing is encrypted with it.
def same_key?(pem, other)
  public_key = OpenSSL::PKey.read(pem)
  public_key.to_der == other.to_der
end

def encrypted?(envelope)
  envelope.key?("ciphertext")
end
