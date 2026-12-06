# Installing and running Scoras PQC

Scoras PQC is a single statically-linked Rust binary. There is nothing to install
at runtime — no Python, no OpenSSL. Pick whichever method fits your environment.

- [Prebuilt binaries](#prebuilt-binaries)
- [From source with Cargo](#from-source-with-cargo)
- [cargo-binstall](#cargo-binstall)
- [Homebrew (macOS and Linux)](#homebrew-macos-and-linux)
- [Windows: Scoop and winget](#windows-scoop-and-winget)
- [Docker](#docker)
- [Run directly from GitHub](#run-directly-from-github)
- [GitHub Action (CI)](#github-action-ci)
- [Inside coding agents (Claude Code, Codex, Cursor, Gemini CLI)](#inside-coding-agents)
- [Operating-system notes](#operating-system-notes)

## Prebuilt binaries

Each release attaches binaries for:

- Linux x86_64 and aarch64 (static `musl` — runs on any distribution: Ubuntu,
  Debian, Fedora, Arch, Alpine, Amazon Linux, RHEL, etc.)
- macOS (universal: Apple Silicon and Intel)
- Windows x86_64

```sh
# Linux/macOS example
curl -L https://github.com/scoras-labs/scoras-pqc/releases/latest/download/scoras-pqc-x86_64-unknown-linux-musl -o scoras-pqc
chmod +x scoras-pqc
./scoras-pqc version
```

On Windows, download `scoras-pqc-x86_64-pc-windows-msvc.exe` from the Releases
page and run it from PowerShell.

## From source with Cargo

Requires the Rust toolchain (https://rustup.rs). CMake and a C toolchain are
needed to build the TLS backend (aws-lc-rs).

```sh
cargo install --git https://github.com/scoras-labs/scoras-pqc
scoras-pqc version
```

To build a fully static Linux binary yourself:

```sh
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

## cargo-binstall

Fetches the prebuilt binary without compiling:

```sh
cargo binstall scoras-pqc
```

## Homebrew (macOS and Linux)

```sh
brew install scoras-labs/tap/scoras-pqc
```

## Windows: Scoop and winget

```powershell
scoop bucket add scoras https://github.com/scoras-labs/scoop-bucket
scoop install scoras-pqc
# or
winget install ScorasDigital.ScorasPQC
```

## Docker

No local install at all; mount the repository read-only:

```sh
docker run --rm -v "$PWD":/src:ro ghcr.io/scoras-labs/scoras-pqc \
  scan --root /src --format md,sarif
```

## Run directly from GitHub

One-off run without keeping it installed:

```sh
# Rust users
cargo install --git https://github.com/scoras-labs/scoras-pqc --root /tmp/scoras-pqc
/tmp/scoras-pqc/bin/scoras-pqc scan --root .

# Or the install script (downloads the right prebuilt binary for your OS/arch)
curl -LsSf https://raw.githubusercontent.com/scoras-labs/scoras-pqc/main/install.sh | sh
```

Always read a remote install script before piping it to a shell. The script is in
the repository for review.

## GitHub Action (CI)

Add post-quantum readiness as a CI gate. The Action runs the binary and uploads
the SARIF so findings appear in the repository's Security tab.

```yaml
# .github/workflows/scoras-pqc.yml
name: Scoras PQC
on: [push, pull_request]
jobs:
  pqc:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: scoras-labs/scoras-pqc-action@v1
        with:
          root: .
          fail-on: high        # fail the build on a high-severity finding
          formats: md,sarif,cbom
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: report/scoras-pqc.sarif
```

## Inside coding agents

Scoras PQC is a normal command-line binary, so any agent that can run a shell
command can use it. Install it once (any method above), then ask the agent to run
it and read the report.

- **Claude Code / Codex / Cursor / Gemini CLI:** install the binary, then prompt
  the agent, e.g. "run `scoras-pqc scan --root . --format md,sarif` and triage
  `report/report.md` with me." The agent reads this repository's `AGENTS.md`
  automatically, so it follows the project rules when contributing.
- **As part of a migration workflow:** keep the agent in an advisory loop — it
  runs the scan, proposes fixes on a branch, and a human reviews. The tool never
  migrates on its own (see `docs/ROADMAP.md`, v0.4).

Scoras PQC is a scanner, not an agent skill by itself. The `AGENTS.md` file
governs agents that build or extend Scoras PQC; end users simply invoke the
binary from whatever agent or terminal they use.

## Operating-system notes

- **Linux:** the `musl` static build has no libc dependency and runs on any
  distribution, including minimal containers (Alpine) and locked-down servers.
- **macOS:** on first run, Gatekeeper may warn about an unsigned binary.
  Right-click → Open, or `xattr -d com.apple.quarantine ./scoras-pqc`. Signed and
  notarized builds are planned.
- **Windows:** SmartScreen may warn on first run of an unsigned binary; choose
  "More info" → "Run anyway". Signed builds are planned.
- **BSD / other Unix:** build from source with Cargo; the Rust toolchain covers
  FreeBSD and others.
