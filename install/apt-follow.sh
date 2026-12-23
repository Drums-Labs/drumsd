# apt-follow.sh: the pinned packages on a host image newer than the apt snapshot (sourced by install.sh; bash).
# shellcheck shell=bash
#
#   apt_install_pinned SNAPSHOT NAME=VERSION...    install them; 0 = installed
#   apt_version_ok VERSION PINNED                  is an installed version acceptable after it?
#
# install/lock.json pins packages at a day of the Ubuntu archive. A cloud image of a later day already has newer builds of
# packages we do not pin but that must match ours exactly (jq and libjq1, gcc's runtime libraries and gcc-14-base, the
# python3.12 packages): apt then stops with "held broken packages", on every fresh host, from the day the image moves.
# Pinning those as well would only move the day.
#
# So: when the pins resolve, nothing changes. When they do not, the same packages come from the host's own Ubuntu
# archive at its current versions, together with whatever they need. None may be older than its pin, and each one that
# differs is named in the install log.
#
# Needs: retry (install/retry.sh), say (install.sh), dpkg, dpkg-query, apt-get. Whether it followed the archive is kept in a
# file, not a variable: install.sh runs it in the background to print progress.
APT_FOLLOWED_MARK=${RETRY_LOG_DIR:-/tmp}/apt-followed

apt_install_pinned() {
  local snap=$1 log=${RETRY_LOG_DIR:-/tmp}/apt-resolve.log pv p got names=(); shift
  rm -f "$APT_FOLLOWED_MARK"
  if ! apt-get install -y -q --dry-run --no-install-recommends --allow-downgrades --snapshot "$snap" "$@" > "$log" 2>&1 \
      && grep -qE 'held broken packages|unmet dependencies' "$log"; then
    : > "$APT_FOLLOWED_MARK"
    say "apt: this host's Ubuntu image is newer than snapshot $snap and the pinned packages do not fit it ($(grep -c 'Depends:' "$log") conflicts, $log): taking the same packages from the current Ubuntu archive"
    for pv in "$@"; do names+=("${pv%%=*}"); done
    retry "apt update (archive)" apt-get update -q || return 1
    retry "apt install (archive)" apt-get install -y -q --no-install-recommends "${names[@]}" || return 1
    for pv in "$@"; do
      p=${pv%%=*}; got=$(dpkg-query -W -f='${Version}' "$p" 2>/dev/null || true)
      [ "$got" = "${pv#*=}" ] || say "apt: $p $got (pinned ${pv#*=})"
    done
    return 0
  fi
  # the pins resolve, or the dry run failed for another reason (a mirror): install with the retries that are for that
  retry "apt install" apt-get install -y -q --no-install-recommends --allow-downgrades --snapshot "$snap" "$@"
}

apt_version_ok() {
  [ "$1" = "$2" ] && return 0
  [ -e "$APT_FOLLOWED_MARK" ] && [ -n "$1" ] && dpkg --compare-versions "$1" ge "$2"
}
