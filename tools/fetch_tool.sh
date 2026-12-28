#!/usr/bin/env bash
# Download a pinned tool release and refuse it unless its SHA-256 matches.
# Dependabot does not update these pins; change version and checksum together,
# taking the checksum from the release's own checksums file.
set -euo pipefail

tool=${1:?usage: fetch_tool.sh <gitleaks|actionlint> <directory>}
dest=${2:?usage: fetch_tool.sh <gitleaks|actionlint> <directory>}

case "$tool" in
  gitleaks)
    url=https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz
    sha256=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
    ;;
  actionlint)
    url=https://github.com/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_linux_amd64.tar.gz
    sha256=8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8
    ;;
  *)
    echo "unknown tool: $tool" >&2
    exit 2
    ;;
esac

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
curl --fail --silent --show-error --location --proto '=https' --retry 3 \
  --output "$work/archive.tar.gz" "$url"
echo "$sha256  $work/archive.tar.gz" | sha256sum --check --quiet
mkdir -p "$dest"
tar -xzf "$work/archive.tar.gz" -C "$dest" "$tool"
