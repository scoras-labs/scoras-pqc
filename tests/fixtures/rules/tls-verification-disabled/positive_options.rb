require "faraday"

def fetch(url)
  Faraday.new(url, ssl: { verify: false }).get
end
