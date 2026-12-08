require "digest"

module Library
  class User
    attr_reader :email, :salt, :crypted_password

    def self.encrypt_password(password, salt)
      Digest::SHA1.hexdigest("--#{salt}--#{password}--")
    end

    def remember_token
      Digest::MD5.hexdigest("#{email}#{Time.now}")
    end

    def matches?(password)
      crypted_password == self.class.encrypt_password(password, salt)
    end
  end
end
