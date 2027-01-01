# Installing Scoras PQC

Scoras PQC is one self-contained executable. There is nothing to install at
runtime: no Python, no OpenSSL, no shared libraries beyond the operating
system's C library (and none at all for the static Linux build).

- [Prebuilt binaries](#prebuilt-binaries)
  - [Linux](#linux)
  - [macOS](#macos)
  - [Windows](#windows)
  - [With cargo-binstall](#with-cargo-binstall)
  - [Verifying downloads](#verifying-downloads)
- [Building from source](#building-from-source)
  - [Build prerequisites per operating system](#build-prerequisites-per-operating-system)
  - [Static Linux binary (musl)](#static-linux-binary-musl)
- [Checking the installation](#checking-the-installation)
- [Networks, proxies and air-gapped machines](#networks-proxies-and-air-gapped-machines)
- [Updating and uninstalling](#updating-and-uninstalling)
- [Planned distribution channels](#planned-distribution-channels)

## Prebuilt binaries

Every [GitHub release](https://github.com/scoras-labs/scoras-pqc/releases) is
built by the [release workflow](../.github/workflows/release.yml) and carries
these archives, plus a `SHA256SUMS` file:

| Platform | Archive | Notes |
|---|---|---|
| Linux x86_64 | `scoras-pqc-<version>-x86_64-unknown-linux-musl.tar.gz` | Fully static; any distribution (Ubuntu, Debian, RHEL, Fedora, Amazon Linux, Alpine, Arch...) |
| Linux ARM64 | `scoras-pqc-<version>-aarch64-unknown-linux-musl.tar.gz` | Fully static; Graviton, Ampere, Raspberry Pi 4/5 (64-bit OS) |
| macOS Apple Silicon | `scoras-pqc-<version>-aarch64-apple-darwin.tar.gz` | M1 and later |
| macOS Intel | `scoras-pqc-<version>-x86_64-apple-darwin.tar.gz` | |
| Windows x86_64 | `scoras-pqc-<version>-x86_64-pc-windows-msvc.zip` | Windows 10, 11, Server 2016+ |

In the commands below, replace `0.4.0` with the release you want.

### Linux

```sh
VERSION=0.4.0
TARGET=x86_64-unknown-linux-musl        # or aarch64-unknown-linux-musl
curl -fsSLO "https://github.com/scoras-labs/scoras-pqc/releases/download/v${VERSION}/scoras-pqc-${VERSION}-${TARGET}.tar.gz"
tar -xzf "scoras-pqc-${VERSION}-${TARGET}.tar.gz"
install -m 0755 "scoras-pqc-${VERSION}-${TARGET}/scoras-pqc" ~/.local/bin/   # or: sudo install -m 0755 ... /usr/local/bin/
scoras-pqc version
```

### macOS

```sh
VERSION=0.4.0
TARGET=aarch64-apple-darwin             # or x86_64-apple-darwin on Intel Macs
curl -fsSLO "https://github.com/scoras-labs/scoras-pqc/releases/download/v${VERSION}/scoras-pqc-${VERSION}-${TARGET}.tar.gz"
tar -xzf "scoras-pqc-${VERSION}-${TARGET}.tar.gz"
sudo install -m 0755 "scoras-pqc-${VERSION}-${TARGET}/scoras-pqc" /usr/local/bin/
scoras-pqc version
```

The binaries are not notarized yet. If macOS blocks a binary you downloaded with
a browser, remove the quarantine attribute after verifying the checksum:
`xattr -d com.apple.quarantine /usr/local/bin/scoras-pqc`. Downloads made with
`curl` are not quarantined.

### Windows

In PowerShell:

```powershell
$Version = "0.4.0"
$Target  = "x86_64-pc-windows-msvc"
$Name    = "scoras-pqc-$Version-$Target"
Invoke-WebRequest "https://github.com/scoras-labs/scoras-pqc/releases/download/v$Version/$Name.zip" -OutFile "$Name.zip"
Expand-Archive "$Name.zip" -DestinationPath "$env:LOCALAPPDATA\Programs\scoras-pqc" -Force
# Add the folder to your user PATH (open a new terminal afterwards)
$Dir = "$env:LOCALAPPDATA\Programs\scoras-pqc\$Name"
[Environment]::SetEnvironmentVariable("Path", [Environment]::GetEnvironmentVariable("Path", "User") + ";$Dir", "User")
& "$Dir\scoras-pqc.exe" version
```

Windows SmartScreen may warn about an unsigned executable the first time it
runs; verify the checksum first.

### With cargo-binstall

[cargo-binstall](https://github.com/cargo-bins/cargo-binstall) finds the crate
on crates.io and installs the archive of the GitHub release for your platform,
without compiling:

```sh
cargo binstall scoras-pqc
```

### Verifying downloads

Download `SHA256SUMS` from the same release and check the archive:

```sh
sha256sum --check --ignore-missing SHA256SUMS          # Linux
shasum -a 256 --check --ignore-missing SHA256SUMS      # macOS
```

```powershell
(Get-FileHash .\scoras-pqc-0.4.0-x86_64-pc-windows-msvc.zip -Algorithm SHA256).Hash
# compare with the matching line in SHA256SUMS
```

## Building from source

Requirements: [Rust](https://rustup.rs) **1.88 or newer** and a C compiler (the
TLS backend, aws-lc-rs, compiles AWS-LC from source). Then:

```sh
# The latest release, from crates.io
cargo install --locked scoras-pqc

# A specific release
cargo install --locked scoras-pqc --version 0.4.0

# Latest code from the default branch
cargo install --locked --git https://github.com/scoras-labs/scoras-pqc

# Or from a clone
git clone https://github.com/scoras-labs/scoras-pqc
cd scoras-pqc
cargo build --release          # binary: target/release/scoras-pqc (scoras-pqc.exe on Windows)
```

`cargo install` places the binary in `~/.cargo/bin` (`%USERPROFILE%\.cargo\bin`
on Windows), which `rustup` adds to your `PATH`.

AWS-LC is always built from the source vendored in the `aws-lc-sys` crate and
linked statically. The repository's `.cargo/config.toml` sets
`AWS_LC_SYS_USE_SYSTEM=0` so that a copy of AWS-LC installed on the build
machine is never picked up; set the same variable when you build with
`cargo install`, which does not read that file:

```sh
AWS_LC_SYS_USE_SYSTEM=0 cargo install --locked scoras-pqc
```

### Build prerequisites per operating system

| System | Command |
|---|---|
| Debian, Ubuntu | `sudo apt-get install -y build-essential` |
| Fedora, RHEL, Rocky, Alma | `sudo dnf install -y gcc gcc-c++ make` |
| Amazon Linux 2023 | `sudo dnf install -y gcc gcc-c++ make` |
| Arch, Manjaro | `sudo pacman -S --needed base-devel` |
| Alpine | `apk add build-base` |
| openSUSE | `sudo zypper install -y gcc gcc-c++ make` |
| macOS | `xcode-select --install` |
| Windows | [Visual Studio Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/) with the "Desktop development with C++" workload, then `rustup default stable-msvc` |

CMake is not required: aws-lc-sys uses its built-in `cc` builder and falls back
to CMake only in special configurations. On Windows, NASM is not required
either: Scoras PQC enables the assembly objects that ship with aws-lc-sys
(`prebuilt-nasm`) for Windows builds.

### Static Linux binary (musl)

A `musl` build has no dynamic dependencies at all and runs on any Linux
distribution, including minimal containers:

```sh
sudo apt-get install -y musl-tools                     # provides musl-gcc
rustup target add x86_64-unknown-linux-musl
cargo build --release --locked --target x86_64-unknown-linux-musl
ldd target/x86_64-unknown-linux-musl/release/scoras-pqc   # "statically linked" / "not a dynamic executable"
```

On an ARM64 Linux machine use `aarch64-unknown-linux-musl`. The CI builds and
checks both on every change.

## Checking the installation

```sh
scoras-pqc version
scoras-pqc scan --help
```

`scoras-pqc version` prints the version, the TLS backend and the key-exchange
groups the probe offers. To see real findings, scan the demo project from a
clone of this repository:

```sh
scoras-pqc scan --root examples/demo-app --out /tmp/pqc-demo
```

To try the TLS probe without the internet, start the local test servers
(one hybrid post-quantum, one classic) from a clone:

```sh
cargo run --example tls_test_server -- --dir /tmp/pqc-ca
# in another terminal:
scoras-pqc tls localhost:8443 localhost:8444 --ca /tmp/pqc-ca/ca.pem --rounds 1 --pause 0
```

## Networks, proxies and air-gapped machines

- `scan` never uses the network, so it works on air-gapped machines. Copy the
  binary and run it.
- `tls` opens direct TCP connections to the hosts you name (default port 443).
  It does not use HTTP proxies (`HTTPS_PROXY` is ignored), because a proxy would
  terminate TLS itself and hide the endpoint's real behaviour. Run it from a
  network position that can reach the endpoints directly.
- Server certificates are verified against the Mozilla root store bundled in the
  binary (`webpki-roots`), not the operating system's store. For endpoints signed
  by an internal CA, pass the CA certificate with `--ca ca.pem`.

## Updating and uninstalling

- Installed with Cargo: run the same `cargo install` or `cargo binstall` command
  again to update; `cargo uninstall scoras-pqc` to remove.
- Installed from an archive: replace or delete the `scoras-pqc` binary. Scoras
  PQC writes no configuration, cache or state outside the report directory you
  choose.

## Planned distribution channels

Not available yet; tracked in the [roadmap](ROADMAP.md): a Homebrew tap, Scoop
and winget manifests, and a minimal container image.

The GitHub Action is available: see
[Continuous integration](USAGE.md#continuous-integration).
