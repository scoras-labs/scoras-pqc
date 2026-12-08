defmodule Uplink.Clients do
  @moduledoc "Clients of the uplink. TLS 1.0 was the floor of the first depot."

  def legacy(host) do
    :ssl.connect(host, 443, versions: [:tlsv1, :"tlsv1.1", :"tlsv1.2"])
  end

  def current(host) do
    :ssl.connect(host, 443, versions: [:"tlsv1.2", :"tlsv1.3"], verify: :verify_peer, cacerts: :public_key.cacerts_get())
  end

  def unverified(host) do
    :ssl.connect(host, 443, verify: :verify_none)
  end

  def fetch(url) do
    HTTPoison.get(url, [], hackney: [:insecure])
  end

  def request(url) do
    Req.get(url, connect_options: [transport_opts: [verify: :verify_none]])
  end
end
