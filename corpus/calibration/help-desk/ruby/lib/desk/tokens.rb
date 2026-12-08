require "securerandom"

module Desk
  module Tokens
    ALPHABET = [*"A".."Z", *"2".."9"].freeze

    def self.session_token
      Array.new(32) { ALPHABET[rand(ALPHABET.size)] }.join
    end

    def self.reset_code
      format("%06d", Random.new.rand(1_000_000))
    end

    def self.new_session_token
      SecureRandom.urlsafe_base64(24)
    end

    def self.new_reset_code
      format("%06d", SecureRandom.random_number(1_000_000))
    end

    def self.retry_delay(attempt)
      [30.0, 2**attempt].min * (0.5 + rand)
    end

    def self.pick_agent(agents)
      agents[rand(agents.size)]
    end
  end
end
