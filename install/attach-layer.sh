#!/usr/bin/env bash
# Attach an image layer read-only (run by drums-image-layer.service, after drums-boot.service has attached and verified
# the base image, before drumsd and drums-origin; install.sh also runs it before it inspects the root). A layer is a
# qcow2 whose backing file is the pinned base image: a fix to the image that leaves the base's sha256 as it is.
# Only hosts with /etc/drums/image-layer.env have one. It reads:
#   LAYER_IMAGE   the layer qcow2 (backing file: the pinned base image)
#   LAYER_SHA256  its pinned sha256
#   LAYER_MOUNT   where drumsd's `lower` points (e.g. /mnt/osworld-l1)
#   LAYER_NBD     the nbd device for it (not /dev/nbd0, which the base uses)
# The layer must be an ext4 mount of its own, not an overlay: hardened slots idmap their lower layer, and Linux refuses
# to idmap an overlayfs mount (mount_setattr EINVAL).
set -euo pipefail
E=/etc/drums D=/var/lib/drums LAB=${LAB:-/opt/drums/src/drumsd/python}
say() { echo "$(date -u +%FT%TZ) [drums-image-layer] $*"; }
die() { echo "$(date -u +%FT%TZ) [drums-image-layer] FAILED: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "run as root"
[ -n "${IMAGE_SHA256:-}" ] || . "$E/boot.env"   # IMAGE_SHA256 of the base (install.sh passes it before boot.env exists)
. "$E/image-layer.env"
STATE=$D/image-layer-mount.json DEV=${LAYER_NBD##*/}
BASE=$D/image/Ubuntu.qcow2
findmnt -n /mnt/osworld >/dev/null || die "the base image is not mounted (drums-boot.service)"
# the layer's backing file must be the verified base, by path, and the base must still match its verified marker
bf=$(qemu-img info -U --output=json "$LAYER_IMAGE" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("full-backing-filename",""))')
[ "$bf" = "$BASE" ] || die "$LAYER_IMAGE is backed by '$bf', not $BASE"
[ "$(cat "$D/image/qcow2.verified")" = "$IMAGE_SHA256 $(stat -c %s.%Y "$BASE")" ] || die "$BASE does not match its verified marker"
if findmnt -n "$LAYER_MOUNT" >/dev/null; then
  if [ -s "$STATE" ] && [ -e "/sys/block/$DEV/pid" ]; then say "layer already attached at $LAYER_MOUNT"; exit 0; fi
  umount "$LAYER_MOUNT" || die "cannot unmount stale $LAYER_MOUNT"
fi
rm -f "$STATE"
if [ -e "/sys/block/$DEV/pid" ]; then
  qemu-nbd --disconnect "$LAYER_NBD" >/dev/null || die "cannot disconnect $LAYER_NBD"
  for _ in $(seq 1 40); do [ -e "/sys/block/$DEV/pid" ] || break; sleep 0.5; done
fi
# the same verified read-only attach as the base (sha256 checked, cached by size and mtime)
PYTHONPATH="$LAB" PYTHONDONTWRITEBYTECODE=1 python3 -m sharedos_rootfs.image attach --image "$LAYER_IMAGE" \
  --expected-sha256 "$LAYER_SHA256" --mountpoint "$LAYER_MOUNT" --state "$STATE" --nbd "$LAYER_NBD" \
  > "$D/image-layer-attach.log" 2>&1 || { cat "$D/image-layer-attach.log"; die "layer attach"; }
findmnt -n "$LAYER_MOUNT" >/dev/null || die "$LAYER_MOUNT is not mounted after attach"
say "layer $LAYER_SHA256 mounted read-only at $LAYER_MOUNT"
