#!/usr/bin/env bash
# Build the pinned OpenSSL release from source and install only its command-line
# program. Dependabot does not update this pin; take a new checksum from the
# release's own .sha256 file.
set -euo pipefail

prefix=${1:?usage: build_openssl.sh <directory>}
version=3.5.10
sha256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
url=https://github.com/openssl/openssl/releases/download/openssl-$version/openssl-$version.tar.gz

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
curl --fail --silent --show-error --location --proto '=https' --retry 3 \
  --output "$work/openssl.tar.gz" "$url"
echo "$sha256  $work/openssl.tar.gz" | sha256sum --check --quiet
tar -xzf "$work/openssl.tar.gz" -C "$work"
cd "$work/openssl-$version"
build() {
  ./Configure --openssldir="$prefix/ssl" no-shared no-tests no-docs &&
    make -s -j"$(nproc)" build_programs
}
if ! build >"$work/log" 2>&1; then
  tail -n 40 "$work/log" >&2
  exit 1
fi
mkdir -p "$prefix/bin"
cp apps/openssl "$prefix/bin/openssl"
"$prefix/bin/openssl" version
