require "digest"

# Kept next to the cache, but not a key of it: the code of a link that signs
# a person in.
class CacheStore
  def link_code(user)
    Digest::MD5.hexdigest("#{user.email}#{Time.now}")
  end
end
