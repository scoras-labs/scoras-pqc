require "openssl"

def partner_context
  ctx = OpenSSL::SSL::SSLContext.new
  ctx.max_version = OpenSSL::SSL::TLS1_2_VERSION
  ctx
end
