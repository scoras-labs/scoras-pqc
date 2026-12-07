#!/usr/bin/env bash
# Runs the four gates every change must pass, plus cargo-deny and cargo-audit
# when installed.
# Usage: scripts/check.sh
set -euo pipefail
cd "$(dirname "$0")/.."
export AWS_LC_SYS_USE_SYSTEM=0

step() { printf '\n==> %s\n' "$*"; }

step "cargo fmt --all --check"
cargo fmt --all --check

step "cargo clippy --locked --all-targets -- -D warnings"
cargo clippy --locked --all-targets -- -D warnings

step "cargo build --locked --all-targets"
cargo build --locked --all-targets

step "cargo test --locked"
cargo test --locked

if command -v cargo-deny >/dev/null 2>&1; then
  step "cargo deny check"
  cargo deny check
else
  printf '\n(cargo-deny not installed; skipped. Install with: cargo install --locked cargo-deny)\n'
fi

if command -v cargo-audit >/dev/null 2>&1; then
  step "cargo audit --deny warnings"
  cargo audit --deny warnings
else
  printf '\n(cargo-audit not installed; skipped. Install with: cargo install --locked cargo-audit)\n'
fi

printf '\nAll checks passed.\n'
