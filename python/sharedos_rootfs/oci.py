"""Bring your own computer image: an OCI / Docker image flattened into a read-only lower layer for the `oci` slot profile.

  python -m sharedos_rootfs.oci import --archive IMAGE.tar --out DIR/NAME [--size-slack-mib 512]
  python -m sharedos_rootfs.oci import --docker REF --out DIR/NAME          # `docker save REF` first (needs docker)
  python -m sharedos_rootfs.oci attach --image DIR/NAME.ext4 --expected-sha256 H --mountpoint MNT --state STATE.json
  python -m sharedos_rootfs.oci detach --state STATE.json

`import` reads a `docker save` archive (Docker's manifest.json, or an OCI image layout with index.json), applies its
layers in order with the OCI whiteout rules (`.wh.<name>` deletes <name> of the layers below, `.wh..wh..opq` empties
its directory of the layers below), and writes the result as one ext4 filesystem image (`mkfs.ext4 -d`), plus
DIR/NAME.json: the image's config (Entrypoint, Cmd, Env, User, WorkingDir, ExposedPorts, Labels), the manifest and
layer digests, and the ext4 image's sha256. Nothing is fetched from a registry by this module.

Why ext4 and not a directory or an overlay of the layers: hardened slots idmap their lower layer
(harden.ensure_idmapped_lower) and Linux refuses to idmap an overlayfs mount (mount_setattr EINVAL), as the
osworld-ubuntu qcow2 layers found; a loop-mounted ext4 idmaps like the OSWorld image's own ext4.

`attach` is the read-only mount drumsd's `lower` points to: sha256 checked against the pin first (cached by size and
mtime, as image.verify_image), then `mount -o loop,ro,noload,nodev,nosuid`. The state file carries the verified
image_sha256 for rootfs_inspect --mount-state.

Layer entries are written through a root-confined path resolver: a symlink in the tree is followed as if the tree
were `/`, so no entry, link or hard link can land or point outside the output directory. Device nodes in layers are
skipped and counted (a container runtime gives the container its own /dev; so does the slot). File capabilities
(`security.capability` xattrs) are kept in the filesystem but have no effect in a slot (no_new_privs).
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile

from .image import ImageError, verify_image

WH = ".wh."
WH_OPAQUE = ".wh..wh..opq"
# fixed so the same layers give the same ext4 bytes (mke2fs reads E2FSPROGS_FAKE_TIME for its timestamps)
EXT4_UUID = "d7a5b1e0-0c1e-4b7e-9a11-6f4a2b0c0d0e"
EXT4_HASH_SEED = "5f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b"
EXT4_FAKE_TIME = "1700000000"


class OciError(Exception):
    pass


# ---------------------------------------------------------------------------------------------------------------------
# reading an archive


def _member_bytes(tf: tarfile.TarFile, name: str) -> bytes:
    for cand in (name, "./" + name, name.lstrip("./")):
        try:
            f = tf.extractfile(cand)
        except KeyError:
            continue
        if f is not None:
            return f.read()
    raise OciError(f"{name} is not in the archive")


def _blob_name(digest: str) -> str:
    algo, _, hexd = digest.partition(":")
    if algo != "sha256" or len(hexd) != 64:
        raise OciError(f"unsupported digest {digest!r}")
    return f"blobs/sha256/{hexd}"


def read_archive(path: str) -> dict:
    """{config: dict, config_digest, manifest_digest|None, layers: [archive member names], repo_tags}. Docker's
    manifest.json is used when present (docker save writes it next to the OCI layout since Docker 25), else the OCI
    image layout's index.json (one image manifest, or a platform index with one linux/amd64 entry)."""
    with tarfile.open(path, "r:*") as tf:
        names = set(n.lstrip("./") for n in tf.getnames())
        if "manifest.json" in names:
            man = json.loads(_member_bytes(tf, "manifest.json"))
            if not (isinstance(man, list) and len(man) == 1):
                raise OciError(f"manifest.json lists {len(man) if isinstance(man, list) else '?'} images; save exactly one")
            m = man[0]
            raw_cfg = _member_bytes(tf, m["Config"])
            layers = list(m["Layers"])
            manifest_digest = None
            if "index.json" in names:
                manifest_digest = _single_manifest_digest(tf)
            return {"config": json.loads(raw_cfg), "config_digest": "sha256:" + hashlib.sha256(raw_cfg).hexdigest(),
                    "manifest_digest": manifest_digest, "layers": layers, "repo_tags": m.get("RepoTags") or []}
        if "index.json" in names:
            md = _single_manifest_digest(tf)
            manifest = json.loads(_member_bytes(tf, _blob_name(md)))
            raw_cfg = _member_bytes(tf, _blob_name(manifest["config"]["digest"]))
            return {"config": json.loads(raw_cfg), "config_digest": manifest["config"]["digest"], "manifest_digest": md,
                    "layers": [_blob_name(l["digest"]) for l in manifest["layers"]], "repo_tags": []}
    raise OciError(f"{path}: neither manifest.json nor index.json: not a docker save / OCI layout archive")


def _single_manifest_digest(tf) -> str:
    idx = json.loads(_member_bytes(tf, "index.json"))
    ms = idx.get("manifests") or []
    if len(ms) != 1:
        raise OciError(f"index.json has {len(ms)} manifests; save exactly one image")
    d = ms[0]
    if d.get("mediaType", "").endswith("image.index.v1+json") or d.get("mediaType", "").endswith("manifest.list.v2+json"):
        sub = json.loads(_member_bytes(tf, _blob_name(d["digest"])))
        amd = [m for m in sub.get("manifests", []) if (m.get("platform") or {}).get("os") == "linux"
               and (m.get("platform") or {}).get("architecture") == "amd64"]
        if len(amd) != 1:
            raise OciError(f"the image index has {len(amd)} linux/amd64 manifests")
        return amd[0]["digest"]
    return d["digest"]


def _open_layer(tf: tarfile.TarFile, name: str):
    """A tarfile over one layer member: gzip, bzip2, xz and plain through tarfile; zstd through the zstd binary."""
    f = tf.extractfile(name) or tf.extractfile("./" + name)
    if f is None:
        raise OciError(f"layer {name} is not a regular member")
    head = f.read(4)
    f.seek(0)
    if head == b"\x28\xb5\x2f\xfd":
        if not shutil.which("zstd"):
            raise OciError(f"layer {name} is zstd-compressed and no zstd binary is installed")
        data = subprocess.run(["zstd", "-dc"], input=f.read(), capture_output=True, check=True).stdout
        return tarfile.open(fileobj=io.BytesIO(data), mode="r:")
    return tarfile.open(fileobj=f, mode="r:*")


# ---------------------------------------------------------------------------------------------------------------------
# applying layers


def _parts(name: str) -> list:
    out = []
    for p in name.replace("\\", "/").split("/"):
        if p in ("", "."):
            continue
        if p == "..":
            raise OciError(f"entry {name!r} has a '..' component")
        out.append(p)
    return out


def resolve_in_root(root: str, parts: list, follow_last: bool = False, _depth: int = 0) -> str:
    """The host path of /<parts> inside `root`, following symlinks of the tree as if `root` were `/` (an absolute
    target is taken from `root`, `..` never climbs above it). The last component is followed only with follow_last."""
    if _depth > 40:
        raise OciError("too many levels of symbolic links in " + "/".join(parts))
    cur = []
    for i, p in enumerate(parts):
        last = i == len(parts) - 1
        cand = os.path.join(root, *cur, p)
        if os.path.islink(cand) and (follow_last or not last):
            target = os.readlink(cand)
            base = [] if target.startswith("/") else list(cur)
            for t in target.split("/"):
                if t in ("", "."):
                    continue
                if t == "..":
                    if base:
                        base.pop()
                    continue
                base.append(t)
            resolved = resolve_in_root(root, base, True, _depth + 1)
            cur = _parts(os.path.relpath(resolved, root)) if resolved != root else []
        else:
            cur.append(p)
    return os.path.join(root, *cur) if cur else root


def _remove(path: str) -> None:
    if os.path.islink(path) or not os.path.isdir(path):
        if os.path.lexists(path):
            os.unlink(path)
    else:
        shutil.rmtree(path)


def apply_layer(root: str, layer: tarfile.TarFile, stats: dict) -> None:
    """One layer onto `root`: its whiteouts first (they delete from the layers below), then its entries in order."""
    members = layer.getmembers()
    for m in members:
        parts = _parts(m.name)
        if not parts:
            continue
        base = parts[-1]
        if base == WH_OPAQUE:
            d = resolve_in_root(root, parts[:-1], follow_last=True) if parts[:-1] else root
            if os.path.isdir(d) and not os.path.islink(d):
                for child in os.listdir(d):
                    _remove(os.path.join(d, child))
            stats["opaque"] += 1
        elif base.startswith(WH):
            gone = parts[:-1] + [base[len(WH):]]
            p = resolve_in_root(root, gone)
            if os.path.lexists(p):
                _remove(p)
            stats["whiteouts"] += 1
    for m in members:
        parts = _parts(m.name)
        if not parts or parts[-1].startswith(WH):
            continue
        parent = resolve_in_root(root, parts[:-1], follow_last=True) if parts[:-1] else root
        os.makedirs(parent, exist_ok=True)
        dest = os.path.join(parent, parts[-1])
        if m.isdir():
            if os.path.lexists(dest) and not (os.path.isdir(dest) and not os.path.islink(dest)):
                _remove(dest)
            os.makedirs(dest, exist_ok=True)
        else:
            if os.path.lexists(dest):
                _remove(dest)
            if m.isreg():
                src = layer.extractfile(m)
                with open(dest, "wb") as out:
                    shutil.copyfileobj(src, out, 1 << 20)
                stats["bytes"] += m.size
            elif m.issym():
                os.symlink(m.linkname, dest)
            elif m.islnk():
                target = resolve_in_root(root, _parts(m.linkname))
                if not os.path.lexists(target):
                    raise OciError(f"hard link {m.name} -> {m.linkname}: target missing")
                os.link(target, dest, follow_symlinks=False)
                stats["hardlinks"] += 1
                continue                           # the link shares the target's inode: owner and mode are the target's
            elif m.isfifo():
                os.mkfifo(dest)
            elif m.ischr() or m.isblk():
                stats["devices_skipped"].append("/" + "/".join(parts))
                continue
            else:
                raise OciError(f"entry {m.name}: unsupported type {m.type!r}")
        os.lchown(dest, m.uid, m.gid)
        if not m.issym():
            os.chmod(dest, stat.S_IMODE(m.mode))
        for k, v in (m.pax_headers or {}).items():
            if k.startswith("SCHILY.xattr."):
                try:
                    os.setxattr(dest, k[len("SCHILY.xattr."):], v.encode("utf-8", "surrogateescape"), follow_symlinks=False)
                    stats["xattrs"] += 1
                except OSError as e:
                    stats["xattrs_failed"].append(f"/{'/'.join(parts)} {k}: {e}")
        try:
            os.utime(dest, (m.mtime, m.mtime), follow_symlinks=False)
        except OSError:
            pass
        stats["entries"] += 1


def flatten(archive: str, root: str) -> dict:
    info = read_archive(archive)
    stats = {"entries": 0, "bytes": 0, "hardlinks": 0, "whiteouts": 0, "opaque": 0, "xattrs": 0, "xattrs_failed": [],
             "devices_skipped": []}
    os.makedirs(root, exist_ok=False)
    os.chmod(root, 0o755)
    with tarfile.open(archive, "r:*") as tf:
        for name in info["layers"]:
            with _open_layer(tf, name) as layer:
                apply_layer(root, layer, stats)
    # directory mtimes changed while their children were written: put the layers' last values back (deterministic)
    with tarfile.open(archive, "r:*") as tf:
        dirs = {}
        for name in info["layers"]:
            with _open_layer(tf, name) as layer:
                for m in layer.getmembers():
                    if m.isdir() and _parts(m.name):
                        dirs[tuple(_parts(m.name))] = m.mtime
    for parts, mtime in sorted(dirs.items(), key=lambda kv: -len(kv[0])):
        p = resolve_in_root(root, list(parts))
        if os.path.isdir(p) and not os.path.islink(p):
            os.utime(p, (mtime, mtime), follow_symlinks=False)
    return {**info, "stats": stats}


# ---------------------------------------------------------------------------------------------------------------------
# ext4


def _du_bytes(root: str) -> int:
    total = 0
    for d, dirs, files in os.walk(root):
        for n in files + dirs:
            try:
                st = os.lstat(os.path.join(d, n))
            except OSError:
                continue
            total += st.st_blocks * 512 if st.st_blocks else 4096
    return total


def make_ext4(root: str, out: str, slack_mib: int = 512) -> dict:
    size_mib = int(_du_bytes(root) * 1.15 / (1 << 20)) + slack_mib
    if os.path.exists(out):
        raise OciError(f"{out} exists: refusing to overwrite")
    with open(out, "wb") as f:
        f.truncate(size_mib << 20)
    env = dict(os.environ, E2FSPROGS_FAKE_TIME=EXT4_FAKE_TIME)
    argv = ["mkfs.ext4", "-q", "-F", "-L", "drums-byo", "-U", EXT4_UUID, "-E", f"hash_seed={EXT4_HASH_SEED},root_owner=0:0",
            "-O", "^has_journal", "-m", "0", "-I", "256", "-d", root, out]
    r = subprocess.run(argv, env=env, capture_output=True, text=True)
    if r.returncode != 0:
        os.unlink(out)
        raise OciError(f"mkfs.ext4 rc={r.returncode}: {r.stderr[-800:]}")
    h = hashlib.sha256()
    with open(out, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 22), b""):
            h.update(chunk)
    os.chmod(out, 0o444)
    return {"path": os.path.abspath(out), "size_mib": size_mib, "sha256": h.hexdigest(), "mkfs_argv": argv}


OCI_KEYS = ("Entrypoint", "Cmd", "Env", "User", "WorkingDir", "ExposedPorts", "Labels", "StopSignal")


def import_image(archive: str, out_prefix: str, slack_mib: int = 512, keep_tree: bool = False) -> dict:
    tree = out_prefix + ".tree"
    if os.path.exists(tree):
        shutil.rmtree(tree)
    try:
        info = flatten(archive, tree)
        ext4 = make_ext4(tree, out_prefix + ".ext4", slack_mib)
    finally:
        if not keep_tree and os.path.exists(tree):
            shutil.rmtree(tree)
    cfg = info["config"].get("config") or {}
    rec = {"source": {"archive": os.path.abspath(archive), "repo_tags": info["repo_tags"],
                      "manifest_digest": info["manifest_digest"], "config_digest": info["config_digest"],
                      "layers": info["layers"], "architecture": info["config"].get("architecture"),
                      "os": info["config"].get("os")},
           "oci": {k: cfg.get(k) for k in OCI_KEYS}, "flatten": info["stats"], "ext4": ext4}
    with open(out_prefix + ".json", "x") as f:
        json.dump(rec, f, indent=2)
    return rec


# ---------------------------------------------------------------------------------------------------------------------
# read-only attach


def attach(image: str, expected: str, mountpoint: str, state: str, run=subprocess.run) -> dict:
    v = verify_image(image, expected, state + ".sha-cache")
    os.makedirs(mountpoint, exist_ok=True)
    if run(["findmnt", "-n", mountpoint], capture_output=True).returncode == 0:
        raise OciError(f"{mountpoint} is already a mount point")
    r = run(["mount", "-t", "ext4", "-o", "loop,ro,noload,nodev,nosuid", image, mountpoint], capture_output=True, text=True)
    if r.returncode != 0:
        raise OciError(f"mount rc={r.returncode}: {r.stderr[-400:]}")
    opts = run(["findmnt", "-n", "-o", "OPTIONS,SOURCE", mountpoint], capture_output=True, text=True).stdout.strip()
    if not opts.split(",")[0] == "ro":
        run(["umount", mountpoint])
        raise OciError(f"mount is not read-only: {opts!r}")
    info = {"image": os.path.abspath(image), "mountpoint": mountpoint, "mount": opts, "image_sha256": v["sha256"],
            "sha_from_cache": v["from_cache"], "kind": "oci-ext4"}
    with open(state, "x") as f:
        json.dump(info, f, indent=2)
    return info


def detach(state: str, run=subprocess.run) -> None:
    st = json.load(open(state))
    r = run(["umount", st["mountpoint"]], capture_output=True, text=True)
    if r.returncode != 0 or run(["findmnt", "-n", st["mountpoint"]], capture_output=True).returncode == 0:
        raise OciError(f"cannot unmount {st['mountpoint']}: {r.stderr[-300:]}")
    os.remove(state)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="sharedos_rootfs.oci")
    sub = ap.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("import")
    src = i.add_mutually_exclusive_group(required=True)
    src.add_argument("--archive", help="a `docker save` / OCI layout tar")
    src.add_argument("--docker", help="an image reference in the local Docker daemon (saved first with docker save)")
    i.add_argument("--out", required=True, help="output prefix: PREFIX.ext4 and PREFIX.json")
    i.add_argument("--size-slack-mib", type=int, default=512)
    i.add_argument("--keep-tree", action="store_true")
    a = sub.add_parser("attach")
    a.add_argument("--image", required=True)
    a.add_argument("--expected-sha256", required=True)
    a.add_argument("--mountpoint", required=True)
    a.add_argument("--state", required=True)
    d = sub.add_parser("detach")
    d.add_argument("--state", required=True)
    args = ap.parse_args(argv)
    try:
        if args.cmd == "import":
            archive = args.archive
            if args.docker:
                archive = args.out + ".docker-save.tar"
                subprocess.run(["docker", "save", "-o", archive, args.docker], check=True)
            rec = import_image(archive, args.out, args.size_slack_mib, args.keep_tree)
            print(json.dumps({"ext4": rec["ext4"]["path"], "sha256": rec["ext4"]["sha256"], "oci": rec["oci"],
                              "entries": rec["flatten"]["entries"],
                              "devices_skipped": len(rec["flatten"]["devices_skipped"])}, indent=2))
        elif args.cmd == "attach":
            print(json.dumps(attach(args.image, args.expected_sha256, args.mountpoint, args.state)))
        else:
            detach(args.state)
        return 0
    except (OciError, ImageError, OSError, ValueError, subprocess.CalledProcessError) as e:
        print(f"oci error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
