# Checks the uplink from a depot.
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls -bor [Net.SecurityProtocolType]::Tls11
Invoke-WebRequest -Uri "https://uplink.example.org/health"

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Invoke-WebRequest -Uri "https://uplink.example.org/health"

[System.Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }
Invoke-WebRequest -Uri "https://uplink.example.org/health" -SkipCertificateCheck
Invoke-RestMethod -Uri "https://uplink.example.org/health" -SslProtocol Tls
Invoke-RestMethod -Uri "https://uplink.example.org/health" -SslProtocol Tls13
