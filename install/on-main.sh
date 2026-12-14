#!/usr/bin/env bash
# on-main.sh REPO COMMIT MAIN_REF: exit 0 when COMMIT is MAIN_REF or one of its ancestors in REPO; otherwise say why on
# stderr and exit 1. Hosts run only releases cut from merged main: make-release.sh refuses to build anything else and
# install.sh refuses to install it (both checked against main as the release's drumsd bundle carries it).
set -euo pipefail
repo=${1:?repo}; commit=${2:?commit}; ref=${3:?main ref}
if ! main=$(git -C "$repo" rev-parse -q --verify "$ref^{commit}"); then
  echo "on-main: $ref is not in $repo: cannot show that $commit was merged to main" >&2; exit 1
fi
if ! git -C "$repo" cat-file -e "$commit^{commit}" 2>/dev/null; then
  echo "on-main: commit $commit is not in $repo" >&2; exit 1
fi
if ! git -C "$repo" merge-base --is-ancestor "$commit" "$main"; then
  echo "on-main: $commit is not on main (main is $main): only merged main is released and installed" >&2; exit 1
fi
