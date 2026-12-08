require "openssl"

# Wraps the session key for the recipient.
def wrap(recipient, session_key)
  recipient.public_encrypt(session_key, 4)
end
