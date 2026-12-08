require "faraday"
require "net/http"
require "openssl"

module Uplink
  # SSLv3 and TLS 1.0 are gone from the gateway; this stays for the old depot.
  def self.legacy(host)
    http = Net::HTTP.new(host, 443)
    http.use_ssl = true
    http.ssl_version = :TLSv1
    http
  end

  def self.older(host)
    http = Net::HTTP.new(host, 443)
    http.use_ssl = true
    http.min_version = OpenSSL::SSL::TLS1_VERSION
    http
  end

  def self.current(host)
    http = Net::HTTP.new(host, 443)
    http.use_ssl = true
    http.min_version = OpenSSL::SSL::TLS1_2_VERSION
    http
  end

  def self.unverified(host)
    http = Net::HTTP.new(host, 443)
    http.use_ssl = true
    http.verify_mode = OpenSSL::SSL::VERIFY_NONE
    http
  end

  def self.verified(host)
    http = Net::HTTP.new(host, 443)
    http.use_ssl = true
    http.verify_mode = OpenSSL::SSL::VERIFY_PEER
    http
  end

  def self.context
    context = OpenSSL::SSL::SSLContext.new
    context.ssl_version = :SSLv3
    context
  end

  def self.fetch(url)
    Faraday.new(url, ssl: { verify: false }).get
  end

  def self.fetch_checked(url)
    Faraday.new(url, ssl: { verify: true, min_version: :TLS1_2 }).get
  end
end
