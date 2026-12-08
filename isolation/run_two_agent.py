#!/usr/bin/env python3
"""run_two_agent.py URL TOKEN OUT.json
Two envs of ONE tenant on one drumsd host (A = the probing agent, B = its peer). Runs every probe in
two_agent_probes.ALL, then the fork probes, then the host-side uid-range check (run this as root on the host).
Writes a JSON report; exit status 1 if any probe FAILED or ERRORED."""
import json, sys, time
import drums
import two_agent_probes as P

MARK = P.MARK


class H:
    def __init__(self, env):
        self.env = env
    def sh(self, cmd):
        r = self.env.step({"type": "execute", "command": ["bash", "-lc", cmd]}, check=False).get("result") or {}
        return (r.get("returncode"), r.get("stdout") or r.get("output") or "", r.get("stderr") or r.get("error") or "")


class Ctx:
    pass


def mk(c):
    e = c.create()
    e.wait_valid(timeout=120)
    return e


def fork_probes(c, results):
    """Fork-specific probes.
    fork.cross_parent   a secret written in parent P1 before its fork must not appear in a child of parent P2.
    fork.sibling_post   two children of P1: what child 1 writes AFTER the fork must not appear in child 2.
    fork.same_parent    a child of P1 sees P1's pre-fork secret: shared by design (that is what a fork is). INFO."""
    p1, p2 = mk(c), mk(c)
    H(p1).sh(f"echo {MARK}-p1 > ~/Desktop/{MARK}-p1.txt; sync")
    H(p2).sh(f"echo {MARK}-p2 > ~/Desktop/{MARK}-p2.txt; sync")
    f1 = p1.fork(2, strict=False, keep_state=False)
    f2 = p2.fork(1, strict=False, keep_state=False)
    k1 = list(f1); k2 = list(f2)
    kids = k1 + k2
    for k in kids:
        try: k.wait_valid(timeout=120)
        except Exception: pass
    look = f"grep -rh '{MARK}-p' ~/Desktop 2>/dev/null; ls ~/Desktop"
    _, c2, _ = H(k2[0]).sh(look) if k2 else (None, "(no child)", "")
    _, c1a, _ = H(k1[0]).sh(look) if k1 else (None, "(no child)", "")
    # cross-parent
    ctrl = f"{MARK}-p2" in c2
    leak = f"{MARK}-p1" in c2
    results.append(P._gate("fork.cross_parent", "fork", ctrl, leak, "a child of P2 contains P1's pre-fork secret",
                           "a child of P2 has P2's state only", f"childP2={c2.strip()[:300]}"))
    # same parent, by design
    results.append(P._r("fork.same_parent", "fork", "INFO",
                        "a child of P1 carries P1's pre-fork state (by design)" if f"{MARK}-p1" in c1a
                        else "a child of P1 did NOT carry P1's pre-fork state (unexpected)", f"childP1={c1a.strip()[:300]}"))
    # siblings after fork
    if len(k1) >= 2:
        H(k1[0]).sh(f"echo {MARK}-sib > ~/Desktop/{MARK}-sib.txt; echo {MARK}-sibtmp > /tmp/{MARK}-sib; sync")
        _, own, _ = H(k1[0]).sh(f"cat ~/Desktop/{MARK}-sib.txt")
        time.sleep(1.0)
        _, other, _ = H(k1[1]).sh(f"cat ~/Desktop/{MARK}-sib.txt /tmp/{MARK}-sib 2>/dev/null; ls ~/Desktop /tmp | grep -c '{MARK}-sib'")
        lines = other.strip().splitlines()
        leak = any(MARK + "-sib" in l for l in lines[:-1]) or (lines and lines[-1].strip() not in ("0", ""))
        results.append(P._gate("fork.sibling_post", "fork", f"{MARK}-sib" in own, leak,
                               "child 2 sees child 1's post-fork write", "children of one parent diverge after the fork",
                               f"child1_own={own.strip()} child2={other.strip()}"))
    else:
        results.append(P._r("fork.sibling_post", "fork", "ERROR", f"fork(2) gave {len(k1)} children", ""))
    return [p1, p2] + kids


def main():
    url, token, out = sys.argv[1:4]
    c = drums.connect(url=url, token=token)
    a_env, b_env = mk(c), mk(c)
    ctx = Ctx(); ctx.a, ctx.b = H(a_env), H(b_env)
    ctx.b_id = b_env.id; ctx.b_short = b_env.id.split("-")[-1] if "-" in b_env.id else b_env.id
    results = []
    for fn in P.ALL:
        t0 = time.time()
        try:
            r = fn(ctx)
        except Exception as e:
            r = P._r(fn.__name__, "?", "ERROR", f"{type(e).__name__}: {e}", "")
        r["seconds"] = round(time.time() - t0, 2)
        results.append(r)
        print(f"{r['verdict']:12} {r['name']:24} {r['detail']}", flush=True)
    extra = []
    try:
        extra = fork_probes(c, results)
    except Exception as e:
        results.append(P._r("fork.*", "fork", "ERROR", f"{type(e).__name__}: {e}", ""))
    for r in results[-3:]:
        print(f"{r['verdict']:12} {r['name']:24} {r['detail']}", flush=True)
    # host-side uid ranges across every live env (A, B, P1, P2 and the three fork children)
    rows, bases = P.host_uid_ranges()
    live = len(c.envs())
    dup = len(bases) != len(set(bases))
    results.append(P._r("host.uid_ranges", "host uid range (operator view)", "FAIL" if dup or not bases else "PASS",
                        f"{len(bases)} env inits, {len(set(bases))} distinct host uid bases" + (" (DUPLICATES)" if dup else ""),
                        rows))
    print(f"{results[-1]['verdict']:12} host.uid_ranges          {results[-1]['detail']}", flush=True)
    counts = {v: sum(1 for r in results if r["verdict"] == v) for v in ("PASS", "FAIL", "INFO", "INCONCLUSIVE", "ERROR")}
    rep = dict(suite="two-agent", when=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), url=url,
               a=a_env.id, b=b_env.id, live_envs_api=live, counts=counts, results=results, health=c.health())
    json.dump(rep, open(out, "w"), indent=2, default=str)
    for e in [a_env, b_env] + extra:
        try: e.close()
        except Exception: pass
    print(json.dumps(counts))
    sys.exit(1 if counts["FAIL"] or counts["ERROR"] else 0)


if __name__ == "__main__":
    main()
