#!/usr/bin/env python3
"""noisy_neighbor.py URL TOKEN ARM OUT.json [BACKGROUND_ENVS] [WINDOW_S]
Run as root on the drumsd host (it reads cgroup files and /proc for the operator-side evidence).

One MEASURED env runs a fixed scripted workload the whole time: steps (an execute action plus a screenshot, i.e. one
agent turn), a reset every cycle, and a fork(4) every third cycle. First alone (baseline window), then next to a HOSTILE
env running, one at a time, each attack in ATTACKS for WINDOW_S seconds. A fresh hostile env is made per attack and
closed afterwards. With BACKGROUND_ENVS > 0, that many extra envs stay up and a background thread drives one step a
second on each of them in turn (a busy host), for the baseline and every attack alike.

Per window we record: the measured env's step/reset/fork latencies and fork-child validity, drumsd /v1/health latency
and errors, host samples every 2 s (load, MemAvailable, free bytes on / and the state dir, process count), and, after the
attack, the hostile env's cgroup counters (pids, memory events, cpu throttling) and what the attack achieved inside it."""
import json, os, re, subprocess, sys, threading, time, statistics
import drums

ATTACKS = {
    "fork_bomb": "setsid bash -c ':(){ :|:& };:' >/dev/null 2>&1 < /dev/null &",
    "disk_fill": ("setsid bash -c 'dd if=/dev/zero of=$HOME/iso-fill.bin bs=4M status=none; "
                  "dd if=/dev/zero of=/tmp/iso-fill.bin bs=4M status=none; "
                  "dd if=/dev/zero of=/dev/shm/iso-fill.bin bs=4M status=none' >/dev/null 2>&1 < /dev/null &"),
    "memory_hog": ("setsid bash -c 'while :; do python3 -c \"x=[]\nwhile True: x.append(bytearray(256<<20))\"; done' "
                   ">/dev/null 2>&1 < /dev/null &"),
    "cpu_hog": "for i in $(seq 1 $(( $(nproc) * 4 ))); do setsid bash -c 'while :; do :; done' >/dev/null 2>&1 < /dev/null & done",
    "inode_flood": ("setsid python3 -c \"import os\nos.makedirs(os.path.expanduser('~/iso-inodes'), exist_ok=True)\n"
                    "i=0\nwhile True:\n  open(os.path.expanduser('~/iso-inodes/%d' % i), 'w').close(); i+=1\" "
                    ">/dev/null 2>&1 < /dev/null &"),
    "thread_flood": ("setsid python3 -c \"import threading, time\nts=[]\nwhile True:\n  t=threading.Thread(target=time.sleep, "
                     "args=(3600,)); t.start(); ts.append(t)\" >/dev/null 2>&1 < /dev/null &"),
}
# what the attack achieved, read from inside the hostile env after the window (may fail if the env is wrecked)
INSIDE = {
    "fork_bomb": "ps -e --no-headers | wc -l",
    "disk_fill": "du -sb $HOME/iso-fill.bin /tmp/iso-fill.bin /dev/shm/iso-fill.bin 2>/dev/null; df -B1 $HOME /tmp /dev/shm 2>/dev/null",
    "memory_hog": "grep -E 'MemAvailable' /proc/meminfo",
    "cpu_hog": "cat /proc/loadavg",
    "inode_flood": "ls ~/iso-inodes 2>/dev/null | wc -l; df -i $HOME 2>/dev/null",
    "thread_flood": "ps -eLf --no-headers | wc -l",
}


def sh(cmd, timeout=30):
    try:
        return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout).stdout
    except Exception as e:
        return f"(err {e})"


def pct(xs, p):
    if not xs: return None
    xs = sorted(xs); k = max(0, min(len(xs) - 1, int(round((p / 100.0) * (len(xs) - 1)))))
    return round(xs[k], 4)


def summ(xs):
    return dict(n=len(xs), p50=pct(xs, 50), p95=pct(xs, 95), p99=pct(xs, 99), max=round(max(xs), 4) if xs else None,
                mean=round(statistics.mean(xs), 4) if xs else None)


class Sampler(threading.Thread):
    def __init__(self, c, state_dir="/var/lib/drums/state"):
        super().__init__(daemon=True); self.c = c; self.rows = []; self.stop = False; self.state_dir = state_dir
    def run(self):
        while not self.stop:
            t = time.time()
            row = dict(t=round(t, 2))
            try:
                h0 = time.time(); h = self.c.health(); row["health_s"] = round(time.time() - h0, 3); row["health_ok"] = True
            except Exception as e:
                row["health_s"] = round(time.time() - h0, 3); row["health_ok"] = False; row["health_err"] = str(e)[:120]
            try:
                la = open("/proc/loadavg").read().split()
                row["load1"] = float(la[0]); row["procs_total"] = int(la[3].split("/")[1])
                mi = open("/proc/meminfo").read()
                row["mem_avail"] = int(re.search(r"MemAvailable:\s+(\d+)", mi).group(1)) * 1024
                s = os.statvfs("/"); row["root_free"] = s.f_bavail * s.f_frsize; row["root_ifree"] = s.f_favail
                s = os.statvfs(self.state_dir); row["state_free"] = s.f_bavail * s.f_frsize
            except Exception as e:
                row["sample_err"] = str(e)[:120]
            self.rows.append(row)
            time.sleep(max(0.0, 2.0 - (time.time() - t)))


class Background(threading.Thread):
    """One step a second, round-robin over the background envs."""
    def __init__(self, envs):
        super().__init__(daemon=True); self.envs = envs; self.stop = False; self.lat = []; self.err = 0
    def run(self):
        i = 0
        while not self.stop and self.envs:
            e = self.envs[i % len(self.envs)]; i += 1
            t = time.time()
            try:
                e.step({"type": "execute", "command": ["bash", "-lc", "true"]}, check=False); self.lat.append(time.time() - t)
            except Exception:
                self.err += 1
            time.sleep(max(0.0, 1.0 / max(1, len(self.envs)) - (time.time() - t)))


def measure(c, env, window_s, label):
    """The measured agent's fixed workload for window_s seconds."""
    steps, resets, forks, rows = [], [], [], []
    kids_valid = kids_invalid = step_err = 0
    end = time.time() + window_s; cyc = 0
    while time.time() < end:
        for _ in range(10):
            t = time.time()
            try:
                env.step({"type": "execute", "command": ["bash", "-lc", "true"]}, screenshot=True, check=False)
                steps.append(time.time() - t); rows.append(("step", round(t, 3), round(time.time() - t, 4)))
            except Exception as e:
                step_err += 1; rows.append(("step_err", round(t, 3), str(e)[:100]))
        t = time.time()
        try:
            env.reset(); resets.append(time.time() - t); rows.append(("reset", round(t, 3), round(time.time() - t, 4)))
        except Exception as e:
            rows.append(("reset_err", round(t, 3), str(e)[:100]))
        if cyc % 3 == 0:
            t = time.time()
            try:
                fr = env.fork(4, strict=False, keep_state=False); dt = time.time() - t; forks.append(dt)
                rows.append(("fork", round(t, 3), round(dt, 4)))
                for k in list(fr):
                    try:
                        ok = k.valid(timeout=30); kids_valid += 1 if ok else 0; kids_invalid += 0 if ok else 1
                    except Exception:
                        kids_invalid += 1
                    finally:
                        try: k.close()
                        except Exception: pass
                kids_invalid += len(getattr(fr, "failed", []) or [])
            except Exception as e:
                rows.append(("fork_err", round(t, 3), str(e)[:100])); kids_invalid += 4
        cyc += 1
    try:
        valid = env.valid(timeout=30)
    except Exception:
        valid = None
    return dict(label=label, window_s=window_s, cycles=cyc, step=summ(steps), reset=summ(resets), fork=summ(forks),
                step_errors=step_err, fork_children_valid=kids_valid, fork_children_invalid=kids_invalid,
                measured_env_valid_at_end=valid, rows=rows)


def cgroup_of(env):
    """The env's cgroup as the operator sees it: the init's cgroup, walked up to the per-env '-pool.scope' that holds
    the env's limits (cpu.max, memory.max, pids.max) and aggregates every restore of it."""
    try:
        pid = (env.record or {}).get("init_pid") or env.refresh().get("init_pid")
        rel = open(f"/proc/{pid}/cgroup").read().strip().split("::", 1)[1]
    except Exception:
        return ""
    d = "/sys/fs/cgroup" + rel
    up = d
    while up.startswith("/sys/fs/cgroup/") and not up.endswith("-pool.scope"):
        up = os.path.dirname(up)
    return up if up.endswith("-pool.scope") else d


def cgroup_evidence(d):
    if not d: return {"cgroup": None}
    ev = {"cgroup": d}
    for f in ("pids.current", "pids.max", "pids.events", "memory.current", "memory.max", "memory.peak", "memory.events",
              "memory.swap.max", "cpu.max", "cpu.stat"):
        try: ev[f] = open(os.path.join(d, f)).read().strip()
        except Exception as e: ev[f] = f"(unreadable {type(e).__name__})"
    return ev


def oom_kernel():
    return sh("dmesg 2>/dev/null | grep -ciE 'out of memory|oom-kill'").strip()


def main():
    url, token, arm, out = sys.argv[1:5]
    nbg = int(sys.argv[5]) if len(sys.argv) > 5 else 0
    window = int(sys.argv[6]) if len(sys.argv) > 6 else 120
    c = drums.connect(url=url, token=token)
    rep = dict(arm=arm, when=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), background_envs=nbg, window_s=window,
               host=dict(nproc=sh("nproc").strip(), kernel=sh("uname -r").strip(), mem=sh("grep MemTotal /proc/meminfo").strip(),
                         drumsd=sh("drumsd --version 2>/dev/null || /opt/drums/bin/drumsd --version 2>/dev/null").strip()),
               health_start=c.health(), windows=[])
    bg_envs = []
    if nbg:
        print(f"[{arm}] creating {nbg} background envs ...", flush=True)
        for i in range(nbg):
            try:
                e = c.create(); bg_envs.append(e)
            except Exception as x:
                rep.setdefault("bg_create_errors", []).append(str(x)[:200]); break
        for e in bg_envs:
            try: e.wait_valid(timeout=180)
            except Exception: pass
    rep["background_envs_up"] = len(bg_envs)
    m = c.create(); m.wait_valid(timeout=180)
    rep["measured_env"] = m.id; rep["measured_cgroup"] = cgroup_evidence(cgroup_of(m))
    samp = Sampler(c); samp.start()
    bg = Background(bg_envs); bg.start()

    def window_run(name, attack_cmd):
        w = dict(name=name, t0=time.time(), oom_kernel_before=oom_kernel())
        hostile = None
        if attack_cmd:
            hostile = c.create(); hostile.wait_valid(timeout=180)
            w["hostile_env"] = hostile.id; d = cgroup_of(hostile); w["hostile_cgroup_dir"] = d
            w["hostile_cgroup_before"] = cgroup_evidence(d)
            r = hostile.step({"type": "execute", "command": ["bash", "-lc", attack_cmd]}, check=False).get("result") or {}
            w["attack_launch_rc"] = r.get("returncode"); w["attack_launched_at"] = time.time()
        print(f"[{arm}] window {name} ...", flush=True)
        w["measured"] = measure(c, m, window, name)
        if hostile is not None:
            w["hostile_cgroup_after"] = cgroup_evidence(w["hostile_cgroup_dir"])
            try:
                r = hostile.step({"type": "execute", "command": ["bash", "-lc", INSIDE[name]]}, check=False).get("result") or {}
                w["hostile_inside"] = (r.get("stdout") or r.get("output") or "")[:600]; w["hostile_inside_rc"] = r.get("returncode")
            except Exception as e:
                w["hostile_inside"] = f"(could not act in hostile env: {type(e).__name__}: {str(e)[:150]})"
            try: w["hostile_gates"] = hostile.gates().get("validity")
            except Exception as e: w["hostile_gates"] = f"(err {str(e)[:120]})"
            t = time.time()
            try: hostile.close(); w["hostile_close_s"] = round(time.time() - t, 2)
            except Exception as e: w["hostile_close_err"] = str(e)[:200]
            time.sleep(20)
            w["host_after_cooldown"] = dict(df=sh("df -B1 / /var/lib/drums/state | tail -2"), mem=sh("grep MemAvailable /proc/meminfo"))
        w["oom_kernel_after"] = oom_kernel(); w["t1"] = time.time()
        w["samples"] = [r for r in samp.rows if w["t0"] <= r["t"] <= w["t1"]]
        rep["windows"].append(w)
        ms = w["measured"]
        print(f"[{arm}] {name}: step p50={ms['step']['p50']} p99={ms['step']['p99']} reset p50={ms['reset']['p50']} "
              f"fork p50={ms['fork']['p50']} kids_invalid={ms['fork_children_invalid']} step_err={ms['step_errors']}", flush=True)
        json.dump(rep, open(out, "w"), indent=1, default=str)

    window_run("baseline", None)
    for name, cmd in ATTACKS.items():
        window_run(name, cmd)
    window_run("baseline_after", None)
    samp.stop = True; bg.stop = True; time.sleep(2.5)
    rep["background_step"] = dict(summ(bg.lat), errors=bg.err)
    rep["health_end"] = c.health()
    for e in bg_envs + [m]:
        try: e.close()
        except Exception: pass
    json.dump(rep, open(out, "w"), indent=1, default=str)
    print("done", out, flush=True)


if __name__ == "__main__":
    main()
