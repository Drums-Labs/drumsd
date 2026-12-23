#!/usr/bin/env bash
# test_apt_follow.sh: the pinned packages on a host image that is newer than the apt snapshot (install/apt-follow.sh).
# apt-get and dpkg-query are shims; dpkg --compare-versions is the real one when present.
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
export RETRY_LOG_DIR=$T DRUMS_RETRY_ATTEMPTS=2 DRUMS_RETRY_BASE_S=0 DRUMS_RETRY_MAX_S=0 CALLS=$T/calls
. "$HERE/retry.sh"; . "$HERE/apt-follow.sh"
say() { echo "$*" >> "$T/said"; }
fail() { echo "FAIL: $*"; exit 1; }
ok() { echo "PASS $*"; }
cat > "$T/apt-get" <<'SH'
#!/usr/bin/env bash
echo "$*" >> "$CALLS"
case "$*" in
  *--dry-run*) case "$DRY" in
      held) printf 'The following packages have unmet dependencies:\n jq : Depends: libjq1 (= 1.7.1-2) but 1.7.1-3 is to be installed\nE: Unable to correct problems, you have held broken packages.\n'; exit 100 ;;
      mirror) echo "E: Failed to fetch https://snapshot.ubuntu.com 503"; exit 100 ;;
    esac ;;
  *"--snapshot"*) [ "${PINS_FAIL_ONCE:-}" = 1 ] && [ ! -e "$CALLS.once" ] && { touch "$CALLS.once"; echo "E: 503"; exit 100; } ;;
esac
exit 0
SH
cat > "$T/dpkg-query" <<'SH'
#!/usr/bin/env bash
case "$*" in *" jq") printf '1.7.1-3' ;; *" git") printf '2.43-7' ;; esac
SH
command -v dpkg > /dev/null || cat > "$T/dpkg" <<'SH'
#!/usr/bin/env bash
[ "$(printf '%s\n%s\n' "$2" "$4" | sort -V | tail -1)" = "$2" ]
SH
chmod +x "$T/apt-get" "$T/dpkg-query"; [ ! -e "$T/dpkg" ] || chmod +x "$T/dpkg"
run() { rm -f "$CALLS" "$CALLS.once" "$T/said"; touch "$T/said"; PATH="$T:$PATH" apt_install_pinned 20261029T000000Z jq=1.7.1-2 git=2.43-7 > /dev/null; }
ver() { PATH="$T:$PATH" apt_version_ok "$@"; }

DRY=ok; export DRY
run || fail "pins that resolve"
[ "$(tail -1 "$CALLS")" = "install -y -q --no-install-recommends --allow-downgrades --snapshot 20261029T000000Z jq=1.7.1-2 git=2.43-7" ] || fail "$(cat "$CALLS")"
[ "$(wc -l < "$CALLS")" -eq 2 ] && [ ! -s "$T/said" ] || fail "an extra call or line: $(cat "$CALLS" "$T/said")"
ver 1.7.1-2 1.7.1-2 && ! ver 1.7.1-3 1.7.1-2 && ok "pins that resolve: exactly the pins, and nothing else is accepted" || fail "version check"

DRY=held run || fail "an image newer than the snapshot"
grep -qx 'update -q' "$CALLS" && [ "$(tail -1 "$CALLS")" = "install -y -q --no-install-recommends jq git" ] || fail "$(cat "$CALLS")"
grep -q 'jq 1.7.1-3 (pinned 1.7.1-2)' "$T/said" && ! grep -q 'git 2.43' "$T/said" || fail "log: $(cat "$T/said")"
ver 1.7.1-3 1.7.1-2 && ver 1.7.1-2 1.7.1-2 && ! ver 1.7.1-1 1.7.1-2 && ! ver "" 1.7.1-2 \
  && ok "an image newer than the snapshot: the archive's packages, each difference named, never older than the pin" || fail "version check after following"

DRY=mirror PINS_FAIL_ONCE=1 run || fail "a mirror failure"
! grep -q 'install -y -q --no-install-recommends jq git' "$CALLS" && [ "$(grep -c -- '--snapshot' "$CALLS")" -eq 3 ] && ! ver 1.7.1-3 1.7.1-2 \
  && ok "a mirror that fails is retried with the pins, never answered with other versions" || fail "$(cat "$CALLS")"
