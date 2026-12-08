require "openssl"

# must not fire: a floor, and a hybrid group in the list
def site_context
  ctx = OpenSSL::SSL::SSLContext.new
  ctx.min_version = OpenSSL::SSL::TLS1_2_VERSION
  ctx.ecdh_curves = "X25519MLKEM768:X25519"
  ctx
end
