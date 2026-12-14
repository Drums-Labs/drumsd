#!/usr/bin/env bash
# install/on-main.sh: a commit on main passes, a branch commit or a missing main refuses.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
g() { git -C "$t/r" -c user.name=t -c user.email=t@example.com "$@"; }
git init -q -b main "$t/r"
g commit -q --allow-empty -m one; one=$(g rev-parse HEAD)
g commit -q --allow-empty -m two; two=$(g rev-parse HEAD)
g checkout -q -b topic; g commit -q --allow-empty -m branch; br=$(g rev-parse HEAD)
fail=0
expect() { # expect 0|1 DESC ARGS...
  local want=$1 desc=$2; shift 2
  if bash "$here/on-main.sh" "$@" 2>/dev/null; then got=0; else got=1; fi
  if [ "$got" = "$want" ]; then echo "ok - $desc"; else echo "not ok - $desc (exit $got, want $want)"; fail=1; fi
}
expect 0 "main's tip is on main" "$t/r" "$two" refs/heads/main
expect 0 "an older main commit is on main" "$t/r" "$one" refs/heads/main
expect 1 "a branch commit is refused" "$t/r" "$br" refs/heads/main
expect 1 "no main ref is refused" "$t/r" "$two" refs/heads/nope
expect 1 "an unknown commit is refused" "$t/r" 0123456789abcdef0123456789abcdef01234567 refs/heads/main
exit $fail
