# Runs the four gates every change must pass, plus cargo-deny and cargo-audit
# when installed.
# Usage (PowerShell): ./scripts/check.ps1
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
$env:AWS_LC_SYS_USE_SYSTEM = "0"

function Invoke-Step([string]$Title, [scriptblock]$Command) {
    Write-Host "`n==> $Title"
    & $Command
    if ($LASTEXITCODE -ne 0) { throw "failed: $Title" }
}

Invoke-Step "cargo fmt --all --check" { cargo fmt --all --check }
Invoke-Step "cargo clippy --locked --all-targets -- -D warnings" { cargo clippy --locked --all-targets -- -D warnings }
Invoke-Step "cargo build --locked --all-targets" { cargo build --locked --all-targets }
Invoke-Step "cargo test --locked" { cargo test --locked }

if (Get-Command cargo-deny -ErrorAction SilentlyContinue) {
    Invoke-Step "cargo deny check" { cargo deny check }
} else {
    Write-Host "`n(cargo-deny not installed; skipped. Install with: cargo install --locked cargo-deny)"
}

if (Get-Command cargo-audit -ErrorAction SilentlyContinue) {
    Invoke-Step "cargo audit --deny warnings" { cargo audit --deny warnings }
} else {
    Write-Host "`n(cargo-audit not installed; skipped. Install with: cargo install --locked cargo-audit)"
}

Write-Host "`nAll checks passed."
