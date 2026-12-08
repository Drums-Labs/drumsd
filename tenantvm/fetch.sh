#!/usr/bin/env bash
# fetch.sh: download the pinned VMMs into $T4/bin. Every file is checked against its sha256 in pins.env before it is made
# executable or run; a mismatch (or a missing pin) stops here and removes the file.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/pins.env"
mkdir -p "$T4/bin"; cd "$T4/bin"
check() {   # check FILE SHA256: refuse unless FILE has exactly that sha256
  [[ "${2:-}" =~ ^[0-9a-f]{64}$ ]] || { echo "fetch.sh: no sha256 pin for $1 in pins.env" >&2; exit 1; }
  echo "$2  $1" | sha256sum -c --quiet - || { rm -f "$1"; echo "fetch.sh: $1 does not match its pin" >&2; exit 1; }
}
get() {     # get FILE URL SHA256
  [ -f "$1" ] || { curl -fsSL -o "$1.part" "$2"; mv "$1.part" "$1"; }
  check "$1" "$3"; chmod +x "$1"
}
get cloud-hypervisor "$CH_URL" "${CH_SHA256:-}"
get ch-remote "$CH_REMOTE_URL" "${CH_REMOTE_SHA256:-}"
if [ ! -f firecracker ]; then
  [ -f fc.tgz ] || { curl -fsSL -o fc.tgz.part "$FC_URL"; mv fc.tgz.part fc.tgz; }
  check fc.tgz "${FC_TGZ_SHA256:-}"
  tar xzf fc.tgz; cp "release-$FC_VERSION-x86_64/firecracker-$FC_VERSION-x86_64" firecracker
fi
check firecracker "${FC_SHA256:-}"; chmod +x firecracker
./cloud-hypervisor --version; ./firecracker --version | head -1
sha256sum cloud-hypervisor ch-remote firecracker | tee SHA256SUMS
