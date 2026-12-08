[System.Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }
Invoke-WebRequest -Uri "https://depot.example.org/health" -SkipCertificateCheck
