defmodule Depot.Client do
  def connect(host) do
    :ssl.connect(host, 443, versions: [:"tlsv1.2", :"tlsv1.3"])
  end
end
