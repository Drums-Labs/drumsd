"""Bring-your-own image (profile `oci`): layer flattening, the root-confined resolver, the service plan and the guest
shim's PNG encoder. Stdlib + pytest; the flattening tests need lchown (run as root on Linux, skipped otherwise)."""

import io
import json
import os
import struct
import tarfile
import zlib

import pytest

from sharedos_rootfs import guest_shim, oci, tree
from sharedos_rootfs.tree import PlanError

needs_root = pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0, reason="needs root (lchown)")


def _layer(entries) -> bytes:
    """entries: (name, kind, payload) with kind file|dir|sym|link."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, kind, payload in entries:
            ti = tarfile.TarInfo(name)
            ti.mtime = 1_600_000_000
            if kind == "file":
                data = payload.encode()
                ti.size, ti.mode = len(data), 0o644
                tf.addfile(ti, io.BytesIO(data))
                continue
            if kind == "dir":
                ti.type, ti.mode = tarfile.DIRTYPE, 0o755
            elif kind == "sym":
                ti.type, ti.linkname = tarfile.SYMTYPE, payload
            elif kind == "link":
                ti.type, ti.linkname = tarfile.LNKTYPE, payload
            tf.addfile(ti)
    return buf.getvalue()


def _archive(path, layers, config):
    cfg = json.dumps(config).encode()
    with tarfile.open(path, "w") as tf:
        def add(name, data):
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
        add("config.json", cfg)
        names = []
        for i, l in enumerate(layers):
            names.append(f"l{i}/layer.tar")
            add(names[-1], l)
        add("manifest.json", json.dumps([{"Config": "config.json", "Layers": names, "RepoTags": ["x:1"]}]).encode())


def test_read_archive_docker_manifest(tmp_path):
    a = tmp_path / "img.tar"
    _archive(a, [_layer([("etc/", "dir", None)])], {"config": {"Entrypoint": ["/init"], "Env": ["DISPLAY=:99"]}})
    info = oci.read_archive(str(a))
    assert info["layers"] == ["l0/layer.tar"] and info["config"]["config"]["Entrypoint"] == ["/init"]
    assert info["config_digest"].startswith("sha256:") and info["repo_tags"] == ["x:1"]


@needs_root
def test_flatten_applies_whiteouts_and_opaque_dirs(tmp_path):
    l0 = _layer([("etc/", "dir", None), ("etc/a", "file", "a"), ("etc/b", "file", "b"), ("opt/", "dir", None),
                 ("opt/old", "file", "x"), ("usr/", "dir", None), ("usr/lib/", "dir", None), ("lib", "sym", "usr/lib")])
    l1 = _layer([("etc/.wh.a", "file", ""), ("opt/.wh..wh..opq", "file", ""), ("opt/new", "file", "y"),
                 ("lib/z", "file", "through the symlink"), ("etc/b2", "link", "etc/b")])
    a = tmp_path / "img.tar"
    _archive(a, [l0, l1], {"config": {}})
    root = tmp_path / "root"
    rec = oci.flatten(str(a), str(root))
    assert not (root / "etc/a").exists() and (root / "etc/b").read_text() == "b"
    assert sorted(os.listdir(root / "opt")) == ["new"]
    assert (root / "usr/lib/z").read_text() == "through the symlink" and os.path.islink(root / "lib")
    assert os.stat(root / "etc/b2").st_ino == os.stat(root / "etc/b").st_ino
    assert rec["stats"]["whiteouts"] == 1 and rec["stats"]["opaque"] == 1


def test_resolver_never_leaves_the_root(tmp_path):
    root = tmp_path / "root"
    (root / "a").mkdir(parents=True)
    os.symlink("/../../../etc", root / "a" / "up")
    os.symlink("../../..", root / "a" / "rel")
    p = oci.resolve_in_root(str(root), ["a", "up", "passwd"])
    assert p == str(root / "etc" / "passwd")
    p = oci.resolve_in_root(str(root), ["a", "rel", "x"])
    assert p == str(root / "x")
    with pytest.raises(oci.OciError):
        oci._parts("a/../../b")


def _plan(**over):
    o = {"argv": ["/usr/bin/tini", "--", "/usr/local/bin/start-desktop", "init"], "env": {"DISPLAY": ":99", "LANG": "en_US.UTF-8"},
         "extra_env": {"ENVIRONMENT_NAME": "desktop-benchlab"}, "user": "root", "working_dir": "/home/user",
         "display": ":99", "root_exec_port": 5001, "root_exec_token": "t" * 43,
         "ready": [{"http": "http://127.0.0.1:18765/.well-known/agent-card.json"}],
         "display_timeout_s": None, "hostname": "drums-desktop", "etc_hosts_has_localhost": False}
    o.update(over)
    return {"profile": "oci", "guest_service_port": 5000, "oci": o, "tty_gid": 5, "hostname": "drums-desktop",
            "user": {"name": "user", "uid": 1000, "gid": 1000, "home": "/home/user", "shell": "/bin/bash", "groups": [],
                     "group_names": []},
            "inspection": {"ok_for_server": True, "blockers": [], "binaries": {"python3": "/usr/bin/python3"}}}


def test_oci_services_run_the_images_own_start_then_the_shim_then_probes():
    specs = tree.services_plan(_plan())
    assert [s["name"] for s in specs] == ["entrypoint", "server", "root-exec", "ready-0"]
    ep, srv, root, probe = specs
    assert ep["argv"][0] == "/usr/bin/tini" and ep["user"] == "root" and ep["env"] == "oci"
    assert ep["wait"]["path"] == "/tmp/.X11-unix/X99" and ep["critical"]
    # the guest port answers as the desktop user (no "user": "root"), from the user's home
    assert srv["argv"][:3] == ["/usr/bin/python3", "-c", tree.SHIM_PLACEHOLDER] and "user" not in srv
    assert srv["env"] == "oci_user" and srv["argv"][-2:] == ["--cwd", "/home/user"]
    assert srv["wait"]["tcp"] == ["127.0.0.1", 5000]
    # the root channel: token in its environment only, never in its argv
    assert root["user"] == "root" and root["env_extra"] == {tree.ROOT_TOKEN_ENV: "t" * 43}
    assert "t" * 43 not in " ".join(root["argv"]) and root["argv"][-2:] == ["--token-env", tree.ROOT_TOKEN_ENV]
    assert probe["kind"] == "probe" and probe["http"].endswith("/.well-known/agent-card.json")


def test_no_root_channel_unless_configured():
    specs = tree.services_plan(_plan(root_exec_port=None))
    assert "root-exec" not in [s["name"] for s in specs]


def test_oci_env_layers_image_env_then_template_env():
    envs = tree.payload_envs(_plan())
    env = envs["oci"]
    assert env["DISPLAY"] == ":99" and env["ENVIRONMENT_NAME"] == "desktop-benchlab" and env["LIBGL_ALWAYS_SOFTWARE"] == "1"
    assert env["GODEBUG"] == "multipathtcp=0"
    assert envs["oci_user"]["HOME"] == "/home/user" and envs["oci_user"]["USER"] == "user"
    assert tree.ROOT_TOKEN_ENV not in env and tree.ROOT_TOKEN_ENV not in envs["oci_user"]


@pytest.mark.parametrize("over,msg", [({"argv": []}, "no Entrypoint"), ({"user": "someone"}, "starts as"),
                                      ({"display": "99"}, "display"), ({"root_exec_port": 5000}, "root_exec_port"),
                                      ({"root_exec_token": "short"}, "token"),
                                      ({"ready": [{"http": "http://10.0.0.1:1/"}]}, "ready")])
def test_oci_services_fail_closed(over, msg):
    with pytest.raises(PlanError, match=msg):
        tree.services_plan(_plan(**over))


def test_oci_mounts_keep_the_images_tmp_and_run():
    p = _plan()
    p.update(merged="/m", lower="/l", upper="/u", work="/w")
    argvs = [s[1] for s in tree.mount_steps(p) if s[0] == "run"]
    assert not any(a[-1] in ("/m/tmp", "/m/run") for a in argvs)
    p["profile"] = "gnome_x11"
    argvs = [s[1] for s in tree.mount_steps(p) if s[0] == "run"]
    assert any(a[-1] == "/m/tmp" for a in argvs) and any(a[-1] == "/m/run" for a in argvs)


def _png_pixels(png):
    assert png[:8] == b"\x89PNG\r\n\x1a\n"
    w, h = struct.unpack(">II", png[16:24])
    i, idat = 8, b""
    while i < len(png):
        n = struct.unpack(">I", png[i:i + 4])[0]
        tag = png[i + 4:i + 8]
        if tag == b"IDAT":
            idat += png[i + 8:i + 8 + n]
        i += 12 + n
    raw = zlib.decompress(idat)
    return w, h, [raw[y * (w * 3 + 1) + 1:(y + 1) * (w * 3 + 1)] for y in range(h)]


def test_png_encoder_maps_x_pixels_to_rgb_with_padding():
    # 2x2, little-endian BGRX, bytes_per_line padded to 12
    rows = [bytes([1, 2, 3, 0, 4, 5, 6, 0]) + b"\0" * 4, bytes([7, 8, 9, 0, 10, 11, 12, 0]) + b"\0" * 4]
    w, h, px = _png_pixels(guest_shim.encode_png(b"".join(rows), 2, 2, 12, True, 16))
    assert (w, h) == (2, 2)
    assert px[0] == bytes([3, 2, 1, 6, 5, 4]) and px[1] == bytes([9, 8, 7, 12, 11, 10])


def test_shim_multipart_parser():
    body = (b"--B\r\nContent-Disposition: form-data; name=\"file_path\"\r\n\r\n/tmp/x\r\n"
            b"--B\r\nContent-Disposition: form-data; name=\"file\"; filename=\"x\"\r\n\r\nDATA\r\n--B--\r\n")
    f = guest_shim.parse_multipart(body, "multipart/form-data; boundary=B")
    assert f["file_path"] == b"/tmp/x" and f["file"] == b"DATA"
