"""Bring your own computer image: make Drums templates of an OCI image (run as root on a drums host; stdlib only).

  # 1. once per image: flatten it (sharedos_rootfs.oci import), then point this host's drumsd at it
  byo_bringup.py prepare --import-record /var/lib/drums-byo/NAME.json --mount /mnt/byo-NAME \
      --rootfs-config /etc/drums/rootfs-config-byo.json --drumsd-config /etc/drums/drumsd.json \
      [--ready-http http://127.0.0.1:18765/.well-known/agent-env.json] [--root-exec-port 5001] [--extra-port 18765 ...]
  # 2. once per environment variant: a template whose image's start ran with ENV (a JSON object of variables)
  byo_bringup.py template --id NAME-v1 --slot 1 --env-json v1.json --rootfs-config ... --drumsd-config ... \
      --record bringup-v1.json [--agentenv-ready 18765] [--settle-s 5]

`prepare` attaches the ext4 image read-only (sha256 checked), inspects it with the import record (profile `oci`),
writes the rootfs config, and rewrites drumsd's `lower`, `image_sha256`, `py_config` and `extra_ports` (the old file
is kept as drumsd.json.pre-byo-<epoch>). drumsd must be restarted afterwards; installed images of the old lower go
stale and are re-provisioned only by their own bring-up.

`template` provisions a slot cold from the image with ENV baked in (`oci.env`), waits for the Drums guest shim, the
template's readiness probes (inside the slot) and, with --agentenv-ready PORT, for AgentEnv's computer-ready status
of the driver on PORT (asked from inside the desktop through the shim). Then the snapshot (CRIU dump + upper layer),
drumsd adopts it as checkpoint NAME, one desktop is created from it and must pass every gate, and is deleted. Every
step's seconds go to --record, with the cold start's seconds: that is what a desktop costs without a template.
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
PY = os.path.join(os.path.dirname(HERE), "python")


def http(url, method="GET", body=None, token=None, timeout=60):
    data = None if body is None else json.dumps(body).encode()
    h = {"Content-Type": "application/json"}
    if token:
        h["Authorization"] = f"Bearer {token}"
    with urllib.request.urlopen(urllib.request.Request(url, data=data, method=method, headers=h), timeout=timeout) as r:
        raw = r.read()
    try:
        return json.loads(raw)
    except ValueError:
        return raw


def run_py(module, *args, env=None, timeout=900, py_src=PY):
    r = subprocess.run([sys.executable, "-m", module, *args], cwd=py_src, capture_output=True, text=True, timeout=timeout,
                       env=dict(os.environ, PYTHONPATH=py_src, PYTHONDONTWRITEBYTECODE="1", **(env or {})))
    if r.returncode != 0:
        raise RuntimeError(f"{module} {' '.join(args)} rc={r.returncode}: {(r.stderr or r.stdout)[-2000:]}")
    return r.stdout


def prepare(a):
    rec = json.load(open(a.import_record))
    ext4, sha = rec["ext4"]["path"], rec["ext4"]["sha256"]
    state = f"/var/lib/drums/byo-mount-{os.path.basename(a.mount)}.json"
    if not os.path.exists(state):
        print(run_py("sharedos_rootfs.oci", "attach", "--image", ext4, "--expected-sha256", sha, "--mountpoint", a.mount,
                     "--state", state, py_src=a.py_src))
    insp = f"/etc/drums/inspection-byo-{os.path.basename(a.mount)}.json"
    if os.path.exists(insp):
        os.rename(insp, f"{insp}.{int(time.time())}")
    subprocess.run([sys.executable, "-m", "sharedos_rootfs.rootfs_inspect", a.mount, "--out", insp, "--mount-state", state,
                    "--oci-record", a.import_record], cwd=a.py_src, check=False,
                   env=dict(os.environ, PYTHONPATH=a.py_src, PYTHONDONTWRITEBYTECODE="1"))
    i = json.load(open(insp))
    if not i["ok_for_server"]:
        raise SystemExit(f"inspection blockers: {i['blockers']}")
    dcfg = json.load(open(a.drumsd_config))
    old_rc = json.load(open(dcfg["py_config"]))
    oci = {"ready": [{"http": u, "timeout_s": 180} for u in a.ready_http], "env": {}}
    if a.root_exec_port:
        tok_file = "/etc/drums/byo-root-exec.token"
        if not os.path.exists(tok_file):
            fd = os.open(tok_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.write(fd, secrets.token_urlsafe(32).encode())
            os.close(fd)
        oci.update(root_exec_port=a.root_exec_port, root_exec_token_file=tok_file)
    if a.control_proxy:
        listen, upstream = (int(x) for x in a.control_proxy.split(":"))
        tok_file = "/etc/drums/byo-control.token"
        if not os.path.exists(tok_file):
            fd = os.open(tok_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.write(fd, secrets.token_urlsafe(32).encode())
            os.close(fd)
        oci["control_proxy"] = {"listen": listen, "upstream": upstream, "token_file": tok_file}
        # only the proxy is forwarded: the image's own port is reachable inside the desktop alone
        a.extra_port = [listen if p == upstream else p for p in a.extra_port]
        if listen not in a.extra_port:
            a.extra_port.append(listen)
    rc = {**{k: old_rc[k] for k in ("state_dir", "vcpus", "memory_mib", "service_base_port", "guest_service_port")
             if k in old_rc},
          "lower": a.mount, "inspection": insp, "image_sha256": sha, "screen": a.screen, "profile": "oci", "oci": oci,
          **({"procview_dir": old_rc["procview_dir"]} if old_rc.get("procview_dir") else {}),
          **({"harden": old_rc["harden"]} if "harden" in old_rc else {})}
    for k, v in old_rc.items():
        rc.setdefault(k, v)
    rc.pop("display_stage_deb", None)
    with open(a.rootfs_config, "w") as f:
        json.dump(rc, f, indent=2)
    os.rename(a.drumsd_config, f"{a.drumsd_config}.pre-byo-{int(time.time())}")
    dcfg.update(lower=a.mount, image_sha256=sha, py_config=a.rootfs_config, py_src=a.py_src)
    ports = [p for p in ([a.root_exec_port] if a.root_exec_port else []) + a.extra_port]
    # bases 2500 apart from the guest port's (the installer's 27500, 30000, ...), all below the kernel's ephemeral
    # range (32768 up by default): a forwarded port there can collide with an outgoing connection's ("bind: in use")
    top = dcfg.get("slot_range", [100, 2000])[1]
    bases = [dcfg["port_base"] + 2500 * (k + 1) for k in range(len(ports))]
    lo_eph = int(open("/proc/sys/net/ipv4/ip_local_port_range").read().split()[0])
    if bases and bases[-1] + top >= lo_eph:
        raise SystemExit(f"{len(ports)} extra ports from {dcfg['port_base']} with slots up to {top} reach the ephemeral "
                         f"port range ({lo_eph}+): lower port_base, slot_range or the number of extra ports")
    dcfg["extra_ports"] = [[b, p] for b, p in zip(bases, ports)]
    with open(a.drumsd_config, "w") as f:
        json.dump(dcfg, f, indent=2)
    os.chmod(a.drumsd_config, 0o644)
    print(json.dumps({"lower": a.mount, "image_sha256": sha, "rootfs_config": a.rootfs_config,
                      "extra_ports": dcfg["extra_ports"], "inspection": insp}, indent=2))


AGENTENV_READY = r'''
import json, sys, urllib.request
base, token = "http://127.0.0.1:%d", %r
card = json.load(urllib.request.urlopen(base + "/.well-known/agent-env.json", timeout=5))
ext = [e for e in card.get("capabilities", {}).get("extensions", []) if e.get("uri") == "urn:agentenv:computer-ready/v1"]
if not ext:
    print(json.dumps({"ready": False, "why": "no computer-ready extension on the card"})); sys.exit(0)
p = ext[0].get("params") or {}
m = (p.get("methods") or {}).get("status") or {}
url = base + (m.get("endpoint") or p.get("endpoint") or "")
verb = (m.get("method") or "POST").upper()
h = {"Content-Type": "application/json", **({"Authorization": "Bearer " + token} if token else {})}
req = urllib.request.Request(url, method=verb, data=None if verb == "GET" else b"{}", headers=h)
print(urllib.request.urlopen(req, timeout=10).read().decode())
'''


def template(a):
    dcfg = json.load(open(a.drumsd_config))
    rc_path = dcfg["py_config"]
    rc = json.load(open(rc_path))
    if rc.get("profile") != "oci":
        raise SystemExit(f"{rc_path} is not an oci rootfs config (run prepare)")
    env = json.load(open(a.env_json))
    vcfg = dict(rc, oci=dict(rc["oci"], env=env))
    vpath = f"{rc_path}.{a.id}.json"
    with open(vpath, "w") as f:
        json.dump(vcfg, f, indent=2)
    token = open(dcfg["token_file"]).read().strip()
    api = "http://" + dcfg["listen"].replace("0.0.0.0", "127.0.0.1")
    port = rc["service_base_port"] + a.slot
    out = {"id": a.id, "slot": a.slot, "env_keys": sorted(env), "steps": []}

    def step(name, t0, **kw):
        out["steps"].append({"step": name, "seconds": round(time.monotonic() - t0, 3), **kw})
        json.dump(out, open(a.record, "w"), indent=1)
        print(f"byo: {name} {out['steps'][-1]['seconds']} s", flush=True)

    venv = {"SHAREDOS_ROOTFS_CONFIG": vpath, "OSWORLD_READY_DISPLAY_PROCS": "Xvfb",
            "PATH": f"{os.path.dirname(dcfg['criu'])}:/usr/sbin:/usr/bin:/sbin:/bin"}
    t0 = time.monotonic()
    run_py("sharedos_rootfs.candidate", "provision", "--slot", str(a.slot), env=venv, py_src=dcfg["py_src"])
    step("provision_cold", t0)     # the image's start, the shim and the template's probes, all ready
    t1 = time.monotonic()
    cp = rc["oci"].get("control_proxy")
    probe_tok, digest_host = None, None
    if a.agentenv_ready and cp:
        # through the control proxy, with a throwaway token whose digest is written into the slot's upper layer for the
        # check and removed before the snapshot: no valid token is ever captured
        import hashlib
        probe_tok = secrets.token_urlsafe(32)
        digest_host = os.path.join(rc["state_dir"], f"slot{a.slot}", "upper", "run", "drums-control", "sha256")
        while not os.path.isdir(os.path.dirname(digest_host)) and time.monotonic() - t1 < 60:
            time.sleep(0.2)
        with open(digest_host, "w") as f:
            f.write(hashlib.sha256(probe_tok.encode()).hexdigest())
        a.agentenv_ready = cp["listen"]
    if a.agentenv_ready:
        last = None
        while time.monotonic() - t1 < 300:
            r = http(f"http://127.0.0.1:{port}/execute", "POST",
                     {"command": ["python3", "-c", AGENTENV_READY % (a.agentenv_ready, probe_tok)], "shell": False}, timeout=30)
            last = (r.get("output") or r.get("error") or "").strip()
            try:
                if json.loads(last.splitlines()[-1]).get("ready"):
                    break
            except (ValueError, IndexError):
                pass
            time.sleep(0.5)
        else:
            raise RuntimeError(f"AgentEnv computer-ready never said ready: {last[-600:]}")
        step("agentenv_ready", t1, status=last[-400:])
    if digest_host:
        os.unlink(digest_host)
    out["cold_start_s"] = round(time.monotonic() - t0, 3)
    time.sleep(a.settle_s)
    t0 = time.monotonic()
    run_py("sharedos_rootfs.candidate", "snapshot", "--slot", str(a.slot), env=venv, py_src=dcfg["py_src"])
    step("snapshot", t0)
    t0 = time.monotonic()
    c = http(f"{api}/v1/checkpoints", "POST", {"id": a.id, "slot": a.slot}, token, timeout=900)
    step("adopt", t0, checkpoint={k: c.get(k) for k in ("id", "slot", "hash_reference")} if isinstance(c, dict) else c)
    t0 = time.monotonic()
    s = http(f"{api}/v1/slots", "POST", {"checkpoint": a.id}, token, timeout=900)
    if s.get("state") != "ready":
        raise RuntimeError(f"smoke desktop is {s.get('state')}: {s.get('last_error')}")
    while True:
        g = http(f"{api}/v1/slots/{s['id']}/gates", token=token)
        if g["validity"]["verdict"] != "pending" or time.monotonic() - t0 > 120:
            break
        time.sleep(0.5)
    http(f"{api}/v1/slots/{s['id']}", "DELETE", token=token)
    step("smoke", t0, desktop=s["id"], timings=s.get("timings"), verdict=g["validity"]["verdict"],
         failed=[x for x in (g.get("gates") or {}).get("gates", []) if x.get("status") != "pass"])
    if g["validity"]["verdict"] != "valid":
        raise SystemExit(f"smoke desktop not valid: {json.dumps(g)[:2000]}")
    return 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("prepare")
    p.add_argument("--import-record", required=True)
    p.add_argument("--mount", required=True)
    p.add_argument("--rootfs-config", required=True)
    p.add_argument("--drumsd-config", required=True)
    p.add_argument("--py-src", default=PY)
    p.add_argument("--screen", default="1920x1080x24")
    p.add_argument("--ready-http", action="append", default=[])
    p.add_argument("--root-exec-port", type=int)
    p.add_argument("--extra-port", type=int, action="append", default=[])
    p.add_argument("--control-proxy", help="LISTEN:UPSTREAM: the image's service on UPSTREAM takes the template's control "
                                           "token; a root proxy on LISTEN (forwarded instead) admits each deploy's own")
    t = sub.add_parser("template")
    t.add_argument("--id", required=True)
    t.add_argument("--slot", type=int, required=True)
    t.add_argument("--env-json", required=True)
    t.add_argument("--drumsd-config", required=True)
    t.add_argument("--record", required=True)
    t.add_argument("--agentenv-ready", type=int)
    t.add_argument("--settle-s", type=float, default=5.0)
    a = ap.parse_args()
    return prepare(a) if a.cmd == "prepare" else template(a)


if __name__ == "__main__":
    sys.exit(main() or 0)
