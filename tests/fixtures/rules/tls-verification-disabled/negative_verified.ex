defmodule Depot.Client do
  def connect(host) do
    :ssl.connect(host, 443, verify: :verify_peer, cacerts: :public_key.cacerts_get())
  end
end
