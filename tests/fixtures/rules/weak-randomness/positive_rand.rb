module Desk
  def self.reset_code
    format("%06d", rand(1_000_000))
  end
end
