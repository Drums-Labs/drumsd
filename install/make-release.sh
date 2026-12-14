#!/usr/bin/env bash
# make-release.sh [--allow-unmerged REASON] OUT_DIR  -- on a machine with the four repos: a self-contained release for install.sh.
# Only merged main is released: the commit must be on origin/main (fetched first), and the drumsd bundle carries main
# (as refs/heads/release-main) next to the release head so install.sh can check the same. --allow-unmerged builds a release from
# another commit (a test build, never for a host without the owner's explicit OK): it is announced on stderr, the
# reason goes into the release as UNMERGED, and install.sh still refuses it without its own --allow-unmerged-release.
#   DRUMS_CRIU=path/to/drums-criu  DRUMS_SDK=path/to/drums-python-sdk (Drums-Labs/drums-python-sdk)
# The release holds install.sh, install/ (lock, hashed Python lock, bring-up), python/ (the runtime's Python side),
# LICENSE, NOTICE and THIRD_PARTY_LICENSES, git bundles of drumsd (this commit) and drums-criu (the commit pinned in
# install/lock.json) and nothing else under sources/, the SDK wheel (sdk/drums*.whl, built from the
# Drums-Labs/drums-python-sdk commit pinned in install/lock.json), the user docs
# (README.md, CHANGELOG.md, docs/ incl. docs/install.md and docs/release-notes/, examples/, api/openapi.json), RELEASE_COMMIT and SHA256SUMS.
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
UNMERGED=""
if [ "${1:-}" = "--allow-unmerged" ]; then UNMERGED="${2:?--allow-unmerged needs a reason}"; shift 2; fi
OUT="$(mkdir -p "${1:?out dir}" && cd "$1" && pwd)"
CRIU="${DRUMS_CRIU:?set DRUMS_CRIU}"; SDK="${DRUMS_SDK:?set DRUMS_SDK}"
[ -z "$(git -C "$HERE" status --porcelain --untracked-files=no)" ] || { echo "drumsd tree has uncommitted changes" >&2; exit 1; }
C=$(git -C "$HERE" rev-parse HEAD)
git -C "$HERE" fetch -q origin "+refs/heads/main:refs/remotes/origin/main" || { echo "cannot fetch origin/main to check the commit was merged" >&2; exit 1; }
MAIN=$(git -C "$HERE" rev-parse refs/remotes/origin/main)
if ! bash "$HERE/install/on-main.sh" "$HERE" "$C" "$MAIN"; then
  if [ -z "$UNMERGED" ]; then echo "refusing to release $C: it is not on main (merge it first)" >&2; exit 1; fi
  { echo "################################################################################"
    echo "# UNMERGED RELEASE of $C (not on main $MAIN)"
    echo "# reason: $UNMERGED"
    echo "# install.sh refuses it without --allow-unmerged-release. Not for a host without the owner's OK."
    echo "################################################################################"; } >&2
fi
lk() { python3 -c "import json; print(json.load(open('$HERE/install/lock.json'))['sources']['$1']['commit'])"; }
for pair in "$CRIU:$(lk drums-criu)" "$SDK:$(lk drums-sdk)"; do
  git -C "${pair%%:*}" cat-file -e "${pair#*:}^{commit}" || { echo "${pair%%:*} lacks ${pair#*:}" >&2; exit 1; }
done
R="$OUT/drums-release-${C:0:12}"
rm -rf "$R"; mkdir -p "$R/sources"
# only the committed files of install/ (an untracked file such as a __pycache__ of a test run must not ship)
git -C "$HERE" archive --format=tar HEAD install python | tar -x -C "$R"; cp "$R/install/install.sh" "$R/install.sh"
# the user docs and the licence files, from the same commit: a customer reads these, not the wheel's source
git -C "$HERE" archive --format=tar HEAD CHANGELOG.md docs examples api/openapi.json verifiers LICENSE NOTICE THIRD_PARTY_LICENSES | tar -x -C "$R"
mv "$R/docs/README.md" "$R/README.md"
for f in LICENSE NOTICE THIRD_PARTY_LICENSES README.md docs/install.md CHANGELOG.md python/sharedos_rootfs/__init__.py python/README.md docs/host-requirements.md docs/actions-and-observations.md docs/validity.md docs/lifecycle.md docs/custom-tasks.md docs/security.md docs/procview.md docs/architecture.md docs/reward-audit.md docs/release-notes/rc1.md docs/design/verifier-sandbox.md api/openapi.json verifiers/drums_t6.py; do
  [ -s "$R/$f" ] || { echo "release is missing $f" >&2; exit 1; }
done
# the shipped lab verifiers hash to what the lock approves (the installer checks the same from the drumsd bundle)
python3 - "$R" <<'PY'
import hashlib, json, sys
r = sys.argv[1]
for name, v in json.load(open(f"{r}/install/lock.json"))["verifiers"].items():
    if not isinstance(v, dict):
        continue
    got = hashlib.sha256(open(f"{r}/{v['path']}", "rb").read()).hexdigest()
    if got != v["sha256"]:
        sys.exit(f"lab verifier {name}: {v['path']} is {got}, install/lock.json says {v['sha256']}")
PY
echo "$C" > "$R/RELEASE_COMMIT"
[ -z "$UNMERGED" ] || printf 'commit %s is not on main %s\nreason: %s\n' "$C" "$MAIN" "$UNMERGED" > "$R/UNMERGED"
bundle() { # bundle REPO NAME COMMIT [EXTRA_REF...]
  local repo=$1 name=$2 commit=$3; shift 3
  git -C "$repo" branch -f "release-$name" "$commit" >/dev/null
  git -C "$repo" bundle create -q "$R/sources/$name.bundle" "release-$name" "$@"
  git -C "$repo" branch -D "release-$name" >/dev/null
}
# drumsd's bundle also carries main as fetched above (head release-main): install.sh checks the release commit is on it
git -C "$HERE" branch -f release-main "$MAIN" >/dev/null
bundle "$HERE" drumsd "$C" release-main
git -C "$HERE" branch -D release-main >/dev/null
bundle "$CRIU" drums-criu "$(lk drums-criu)"
# the wheel from the pinned SDK commit, not the clone's working tree
S=$(mktemp -d); trap 'rm -rf "$S"' EXIT
git -C "$SDK" archive --format=tar "$(lk drums-sdk)" | tar -x -C "$S"
python3 "$HERE/install/build_wheel.py" "$S" "$R/sdk" > /dev/null
(cd "$R" && find . -type f ! -name SHA256SUMS | sort | xargs sha256sum > SHA256SUMS)
# no xattrs or macOS metadata in the tarball: bsdtar (macOS) needs --no-mac-metadata (and COPYFILE_DISABLE), which GNU tar
# (Linux) does not know; GNU tar stores no xattrs unless asked and takes --no-xattrs.
if tar --version 2>/dev/null | grep -q 'GNU tar'; then TARX=(--no-xattrs); else TARX=(--no-mac-metadata --no-xattrs); fi
COPYFILE_DISABLE=1 tar "${TARX[@]}" -C "$OUT" -czf "$R.tar.gz" "$(basename "$R")"
# refuse a tarball that carries anything it must not (another repository's bundle, internal paths, keys, account ids;
# install/check-release.py says what); a refused tarball is deleted so it cannot be uploaded by mistake
python3 "$HERE/install/check-release.py" "$R.tar.gz" || { rm -f "$R.tar.gz"; echo "release refused by install/check-release.py" >&2; exit 1; }
if command -v sha256sum > /dev/null; then sha256sum "$R.tar.gz"; else shasum -a 256 "$R.tar.gz"; fi
