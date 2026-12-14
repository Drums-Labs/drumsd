"""host_config.py KIND EXISTING GENERATED OUT  -- the config install.sh writes when the host already has one.

A host's /etc/drums/drumsd.json and rootfs-config.json carry settings tuned on that host: the image layer drumsd's
`lower` points to, the restore permits, the price, the port and slot ranges. Running install.sh again (an upgrade) keeps
them. Only the keys that name this release's own components (the Python runtime, CRIU, the OSWorld checker server, the
verifier store, the state paths, the pinned base image's sha256) and the switches install.sh takes as flags are taken from the newly generated config,
because a new binary must not run against an old release's files. Keys new in this release are added. A key the
existing file has and this release no longer writes is kept.

KIND is drumsd or rootfs. OUT gets the merged config; stdout gets one line per key that changed, so the install log
shows what an upgrade did. `install.sh --regenerate-config` skips this and writes the generated config as is.
Exit 0 = written, 1 = the existing file is not a JSON object (nothing written), 2 = usage.
"""

import json
import os
import sys

RELEASE_KEYS = {
    "drumsd": {"py_src", "py_config", "criu", "osw", "verifiers", "token_file", "state_dir", "journal_dir", "procview_dir",
               "image_sha256"},
    "rootfs": {"state_dir", "inspection", "image_sha256", "display_stage_deb", "procview_dir", "harden"},
}


def merge(kind: str, existing: dict, generated: dict) -> tuple[dict, list[str]]:
    release = RELEASE_KEYS[kind]
    out = dict(existing)
    notes = []
    for k, v in generated.items():
        if k not in existing:
            out[k] = v
            notes.append(f"{k}: added {json.dumps(v)}")
        elif k in release and existing[k] != v:
            out[k] = v
            notes.append(f"{k}: {json.dumps(existing[k])} -> {json.dumps(v)} (this release's)")
        elif existing[k] != v:
            notes.append(f"{k}: kept {json.dumps(existing[k])} (a fresh config would say {json.dumps(v)})")
    return out, notes


def main(argv: list) -> int:
    if len(argv) != 5 or argv[1] not in RELEASE_KEYS:
        print(__doc__, file=sys.stderr)
        return 2
    kind, existing_p, generated_p, out_p = argv[1:]
    try:
        existing = json.load(open(existing_p))
    except (OSError, ValueError) as e:
        print(f"[host-config] {existing_p} cannot be read ({e}); run with --regenerate-config to replace it", file=sys.stderr)
        return 1
    if not isinstance(existing, dict):
        print(f"[host-config] {existing_p} is not a JSON object; run with --regenerate-config to replace it", file=sys.stderr)
        return 1
    merged, notes = merge(kind, existing, json.load(open(generated_p)))
    tmp = out_p + ".tmp"
    with open(tmp, "w") as f:
        json.dump(merged, f, indent=1)
        f.write("\n")
    os.replace(tmp, out_p)
    for n in notes:
        print(f"[host-config] {os.path.basename(out_p)} {n}")
    if not notes:
        print(f"[host-config] {os.path.basename(out_p)} unchanged")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
