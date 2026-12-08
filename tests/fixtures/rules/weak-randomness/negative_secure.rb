require "securerandom"

module Desk
  def self.reset_code
    format("%06d", SecureRandom.random_number(1_000_000))
  end

  def self.pick_agent(agents)
    agents[rand(agents.size)]
  end
end
