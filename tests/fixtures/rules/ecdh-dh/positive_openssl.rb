require "openssl"

# Finite-field Diffie-Hellman with the peer.
def agree(peer_public)
  own = OpenSSL::PKey::DH.new(2048)
  own.generate_key!
  own.compute_key(peer_public)
end
