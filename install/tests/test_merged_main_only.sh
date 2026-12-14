#!/usr/bin/env bash
# Hosts run only merged main: make-release.sh refuses a commit that is not on origin/main (unless --allow-unmerged,
# which marks the release UNMERGED), and install.sh refuses a release whose commit is not on the main its drumsd bundle
# carries, before checking anything out (unless --allow-unmerged-release, logged and recorded). A static check of both
# scripts; install/on-main.sh itself is tested in test_on_main.sh.
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"; I="$HERE/install.sh"; M="$HERE/make-release.sh"; fail=0
ok() { echo "PASS $*"; }; bad() { echo "FAIL $*"; fail=1; }
line() { grep -n -m1 -F -- "$1" "$I" | cut -d: -f1; }
fetch=$(line 'fetch -q --prune "$REL/sources/$n.bundle"')
gate=$(line '[ "$n" != drumsd ] || merged_main_only "$dst" "$c"')
checkout=$(line 'checkout -q --force "$c"')
for n in fetch gate checkout; do [ -n "${!n}" ] || bad "install.sh is missing $n"; done
[ "$fail" = 0 ] || exit 1
[ "$fetch" -lt "$gate" ] && [ "$gate" -lt "$checkout" ] && ok "install.sh checks main after the fetch and before the checkout" || bad "order: fetch $fetch, gate $gate, checkout $checkout"
grep -q 'refs/remotes/bundle/release-main && return 0' "$I" && grep -q 'hosts run merged main only' "$I" \
  && ok "install.sh stops on a release that is not on main" || bad "install.sh main check"
grep -q -- '--allow-unmerged-release) UNMERGED_OK="${2:?' "$I" && grep -q 'WARNING: INSTALLING AN UNMERGED RELEASE' "$I" && grep -q 'unmerged-release.txt' "$I" \
  && ok "the install override needs a reason, is announced and recorded" || bad "install.sh override"
grep -q 'install/on-main.sh" "$HERE" "$C" "$MAIN"' "$M" && grep -q 'refusing to release $C: it is not on main' "$M" \
  && ok "make-release.sh refuses a commit that is not on origin/main" || bad "make-release.sh main check"
grep -q 'bundle "$HERE" drumsd "$C" release-main' "$M" && ok "make-release.sh bundles main with the release" || bad "make-release.sh bundle"
grep -q '> "$R/UNMERGED"' "$M" && ok "an --allow-unmerged release is marked UNMERGED" || bad "make-release.sh UNMERGED"
exit $fail
