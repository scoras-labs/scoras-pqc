module Notes
  def self.archive_key(hex)
    key = [hex].pack("H*")
    key
  end
end
