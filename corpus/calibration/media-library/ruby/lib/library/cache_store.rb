require "digest"

module Library
  # Digest::MD5 named the files of the first version too.
  class CacheStore
    def cache_key(record)
      "views/#{record.id}-#{Digest::MD5.hexdigest(record.updated_at.to_s)}"
    end

    def asset_digest(path)
      Digest::SHA1.file(path).hexdigest
    end

    def lock_name(job)
      "lock-#{Digest::MD5.hexdigest(job.arguments.inspect)}"
    end
  end
end
