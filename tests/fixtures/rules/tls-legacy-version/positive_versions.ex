defmodule Depot.Client do
  def connect(host) do
    :ssl.connect(host, 443, versions: [:tlsv1, :"tlsv1.1", :"tlsv1.2"])
  end
end
