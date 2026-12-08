require "openssl"

# TLS settings of the outgoing connections.
module Transport
  def self.partner_context
    ctx = OpenSSL::SSL::SSLContext.new
    ctx.max_version = OpenSSL::SSL::TLS1_2_VERSION
    ctx.ecdh_curves = "P-256:P-384"
    ctx
  end

  def self.batch_context
    ctx = OpenSSL::SSL::SSLContext.new
    ctx.ssl_version = :TLSv1_2
    ctx
  end

  def self.site_context
    ctx = OpenSSL::SSL::SSLContext.new
    ctx.min_version = OpenSSL::SSL::TLS1_2_VERSION
    ctx.ecdh_curves = "X25519MLKEM768:X25519"
    ctx
  end
end
