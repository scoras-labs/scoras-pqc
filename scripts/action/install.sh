#!/usr/bin/env bash
# Installs a prebuilt Scoras PQC release for the GitHub Action (action.yml).
#
# Downloads the archive for this runner from the project's GitHub releases,
# checks it against the release's SHA256SUMS, optionally verifies its build
# provenance, and puts the binary on PATH.
#
# Environment (set by action.yml):
#   SCORAS_PQC_ACTION_PATH        checkout of the action (for its Cargo.toml)
#   SCORAS_PQC_VERSION            "", "latest" or a version such as 0.2.0
#   SCORAS_PQC_VERIFY_PROVENANCE  "true" to run `gh attestation verify`
#   RUNNER_OS, RUNNER_ARCH, RUNNER_TEMP, GITHUB_PATH, GITHUB_OUTPUT
set -euo pipefail

repo="scoras-labs/scoras-pqc"

fail() {
  echo "::error title=Scoras PQC::$*"
  exit 1
}

version="${SCORAS_PQC_VERSION:-}"
version="${version#v}"
if [ -z "$version" ]; then
  # The release that matches the ref of this action: release tags always equal
  # the version in Cargo.toml (checked by the release workflow).
  version=$(grep -m1 '^version' "$SCORAS_PQC_ACTION_PATH/Cargo.toml" | cut -d'"' -f2)
elif [ "$version" = latest ]; then
  url=$(curl -fsSL --retry 3 -o /dev/null -w '%{url_effective}' "https://github.com/$repo/releases/latest") ||
    fail "Could not find the latest release of $repo."
  version="${url##*/tag/v}"
fi
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$ ]] ||
  fail "Not a Scoras PQC version: '$version'. Use a version such as 0.2.0, or latest."

case "${RUNNER_OS:-}/${RUNNER_ARCH:-}" in
  Linux/X64) target=x86_64-unknown-linux-musl ;;
  Linux/ARM64) target=aarch64-unknown-linux-musl ;;
  macOS/ARM64) target=aarch64-apple-darwin ;;
  macOS/X64) target=x86_64-apple-darwin ;;
  # Windows on Arm runs the x64 build under emulation.
  Windows/X64 | Windows/ARM64) target=x86_64-pc-windows-msvc ;;
  *) fail "No prebuilt Scoras PQC for ${RUNNER_OS:-?}/${RUNNER_ARCH:-?}. Install it with cargo install instead." ;;
esac

name="scoras-pqc-$version-$target"
case "$target" in
  *windows*) archive="$name.zip" exe=scoras-pqc.exe ;;
  *) archive="$name.tar.gz" exe=scoras-pqc ;;
esac
base="https://github.com/$repo/releases/download/v$version"

dir="${RUNNER_TEMP:?}/scoras-pqc-$version"
rm -rf "$dir"
mkdir -p "$dir"
# Relative file names from here on: sha256sum on Windows marks paths that
# contain a backslash, which would break the comparison below.
cd "$dir"

echo "Downloading $base/$archive"
curl -fsSL --retry 3 -o "$archive" "$base/$archive" ||
  fail "Scoras PQC $version has no published archive for $target. Set the 'version' input to a published release."
curl -fsSL --retry 3 -o SHA256SUMS "$base/SHA256SUMS" ||
  fail "Scoras PQC $version has no SHA256SUMS."

expected=$(awk -v f="$archive" '$2 == f || $2 == "*" f { print $1 }' SHA256SUMS)
if command -v sha256sum >/dev/null 2>&1; then
  actual=$(sha256sum "$archive" | cut -d' ' -f1)
else
  actual=$(shasum -a 256 "$archive" | cut -d' ' -f1)
fi
[ -n "$expected" ] || fail "$archive is not listed in SHA256SUMS."
[ "$expected" = "$actual" ] || fail "Checksum mismatch for $archive: expected $expected, got $actual."
echo "Checksum verified: $actual"

if [ "${SCORAS_PQC_VERIFY_PROVENANCE:-false}" = true ]; then
  gh attestation verify "$archive" --repo "$repo" ||
    fail "No valid build provenance for $archive."
fi

case "$archive" in
  *.zip)
    if command -v unzip >/dev/null 2>&1; then
      unzip -q "$archive"
    else
      7z x -y "$archive" >/dev/null
    fi
    ;;
  *) tar -xzf "$archive" ;;
esac
[ -f "$name/$exe" ] || fail "$archive does not contain $exe."
chmod +x "$name/$exe"

bin_dir="$PWD/$name"
if command -v cygpath >/dev/null 2>&1; then
  bin_dir=$(cygpath -w "$bin_dir")
fi
echo "$bin_dir" >>"$GITHUB_PATH"
echo "version=$version" >>"$GITHUB_OUTPUT"
"./$name/$exe" --version
