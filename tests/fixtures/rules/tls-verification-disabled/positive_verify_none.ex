defmodule Depot.Client do
  def connect(host) do
    :ssl.connect(host, 443, verify: :verify_none)
  end

  def fetch(url) do
    HTTPoison.get(url, [], hackney: [:insecure])
  end
end
