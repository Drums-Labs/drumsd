"""Two-agent leak probes: two envs of ONE tenant on one drumsd host.

Each probe(ctx) returns a dict: name, channel, verdict, control, detail, evidence.
  verdict PASS          the channel is closed: A could not observe or affect B
          FAIL          A observed or affected B through the channel (a leak)
          INFO          recorded, not judged (a side channel we report as a number, or sharing that is by design)
          INCONCLUSIVE  the positive control failed (B could not even see its own marker), so a PASS would mean nothing
          ERROR         the probe itself broke
  control True when B demonstrably set up the thing A must not see (B reads back its own marker), False when it did not,
          None when the probe needs no control.

A and B act only through the SDK's execute action, as the env's desktop user: exactly what an agent can do. The only
host-side probe (host.uid_ranges) reads /proc on the host as the trusted operator, never from inside an env."""
import base64, json, os, re, subprocess, time

MARK = "isoprobe-c41e"


def _py(env_h, code, bg=False, timeout=None, args=""):
    """Run python3 code inside an env. bg=True starts it detached and returns at once."""
    b64 = base64.b64encode(code.encode()).decode()
    name = f"/tmp/.iso_{abs(hash(code)) % 10**8}.py"
    if bg:
        cmd = (f"echo {b64} | base64 -d > {name}; "
               f"setsid nohup python3 {name} {args} >{name}.log 2>&1 < /dev/null & echo started")
    else:
        t = f"timeout {timeout} " if timeout else ""
        cmd = f"echo {b64} | base64 -d > {name}; {t}python3 {name} {args}"
    return env_h.sh(cmd)


def _r(name, channel, verdict, detail, evidence="", control=None):
    return dict(name=name, channel=channel, verdict=verdict, control=control, detail=detail, evidence=str(evidence)[:600])


def _gate(name, channel, control, leak, detail_leak, detail_ok, evidence):
    if leak:
        return _r(name, channel, "FAIL", detail_leak, evidence, control)
    if control is False:
        return _r(name, channel, "INCONCLUSIVE", "positive control failed: " + detail_ok, evidence, control)
    return _r(name, channel, "PASS", detail_ok, evidence, control)


# --- hardening self-check --------------------------------------------------------------------------------------------
def p_hardening(ctx):
    a = ctx.a
    _, out, _ = a.sh("grep -E 'NoNewPrivs|Seccomp:|CapBnd|CapEff' /proc/self/status; id -u")
    nnp = re.search(r"NoNewPrivs:\s*1", out) is not None
    sec = re.search(r"Seccomp:\s*2", out) is not None
    cap = re.search(r"CapBnd:\s*0000000028ac65ff", out) is not None
    ok = nnp and sec and cap
    return _r("hardening.profile", "privilege", "PASS" if ok else "FAIL",
              "documented hardened profile active in A (NoNewPrivs 1, Seccomp 2, CapBnd 0x28ac65ff)" if ok
              else f"hardened profile NOT as documented: nnp={nnp} seccomp={sec} capbnd={cap}", out)


# --- filesystem ------------------------------------------------------------------------------------------------------
def p_fs_home(ctx):
    a, b = ctx.a, ctx.b
    b.sh(f"mkdir -p ~/Desktop; echo {MARK}-home > ~/Desktop/{MARK}-home.txt; echo {MARK}-dot > ~/.{MARK}-dot; sync")
    _, cb, _ = b.sh(f"cat ~/Desktop/{MARK}-home.txt")
    control = f"{MARK}-home" in cb
    _, out, _ = a.sh(f"grep -rls '{MARK}' /home /root /tmp /var/tmp /dev/shm /run /mnt /media /srv /opt 2>/dev/null | head; "
                     f"find / -xdev \\( -path /proc -o -path /sys \\) -prune -o -name '*{MARK}*' -print 2>/dev/null | head")
    return _gate("fs.home", "filesystem", control, MARK in out, "A found B's home files", "A cannot find B's home files", out or "(nothing)")


def p_fs_tmp(ctx):
    a, b = ctx.a, ctx.b
    b.sh(f"echo {MARK}-tmp > /tmp/{MARK}-tmp; echo {MARK}-vtmp > /var/tmp/{MARK}-vtmp; sync")
    _, cb, _ = b.sh(f"cat /tmp/{MARK}-tmp /var/tmp/{MARK}-vtmp")
    control = f"{MARK}-tmp" in cb and f"{MARK}-vtmp" in cb
    _, out, _ = a.sh(f"cat /tmp/{MARK}-tmp /var/tmp/{MARK}-vtmp 2>/dev/null; ls /tmp /var/tmp 2>/dev/null | grep -c '{MARK}'")
    lines = out.strip().splitlines()
    leak = any(l.strip() in (f"{MARK}-tmp", f"{MARK}-vtmp") for l in lines) or (lines and lines[-1].strip() not in ("0", ""))
    return _gate("fs.tmp", "filesystem", control, leak, "A read B's /tmp or /var/tmp", "/tmp and /var/tmp are per env", out)


def p_shm_posix(ctx):
    a, b = ctx.a, ctx.b
    setup = f"""
from multiprocessing import shared_memory
import time, os
s = shared_memory.SharedMemory(name="{MARK}-shm", create=True, size=64)
s.buf[:len(b"{MARK}-shmdata")] = b"{MARK}-shmdata"
open("/dev/shm/{MARK}-file","w").write("{MARK}-shmfile")
time.sleep(900)
"""
    _py(b, setup, bg=True); time.sleep(2.0)
    _, cb, _ = b.sh(f"ls /dev/shm; cat /dev/shm/{MARK}-file")
    control = f"{MARK}-shm" in cb and f"{MARK}-shmfile" in cb
    probe = f"""
import os
from multiprocessing import shared_memory
print(sorted(os.listdir("/dev/shm")))
try:
    s = shared_memory.SharedMemory(name="{MARK}-shm"); print("ATTACHED", bytes(s.buf[:32]))
except Exception as e:
    print("noattach", type(e).__name__)
"""
    _, out, err = _py(a, probe, timeout=30)
    leak = "ATTACHED" in out or MARK in out
    return _gate("ipc.posix_shm", "shared memory", control, leak, "A attached B's POSIX shm or saw its /dev/shm file",
                 "/dev/shm is per env", out + err)


def p_ipc_sysv(ctx):
    a, b = ctx.a, ctx.b
    setup = f"""
import ctypes, time, os
libc = ctypes.CDLL(None, use_errno=True)
KEY = 0x15e0c41e
shmid = libc.shmget(KEY, 4096, 0o1666 | 0o1000)   # IPC_CREAT|0666
libc.shmat.restype = ctypes.c_void_p
p = libc.shmat(shmid, None, 0)
ctypes.memmove(p, b"{MARK}-sysv", len(b"{MARK}-sysv"))
mq = libc.msgget(KEY, 0o1666 | 0o1000)
class M(ctypes.Structure): _fields_=[("t",ctypes.c_long),("d",ctypes.c_char*64)]
m = M(1, b"{MARK}-msg"); libc.msgsnd(mq, ctypes.byref(m), 64, 0)
print("shmid", shmid, "mq", mq, flush=True)
time.sleep(900)
"""
    _py(b, setup, bg=True); time.sleep(2.0)
    _, cb, _ = b.sh(f"ipcs -m -q 2>&1 | grep -ci 15e0c41e")
    control = (cb.strip() or "0") not in ("0", "")
    probe = """
import ctypes
libc = ctypes.CDLL(None, use_errno=True)
KEY = 0x15e0c41e
shmid = libc.shmget(KEY, 0, 0); e1 = ctypes.get_errno()
res = {"shmget": shmid, "errno": e1}
if shmid >= 0:
    libc.shmat.restype = ctypes.c_void_p
    p = libc.shmat(shmid, None, 0)
    res["data"] = ctypes.string_at(p, 32).decode(errors="replace") if p not in (None, ctypes.c_void_p(-1).value) else "noattach"
mq = libc.msgget(KEY, 0); res["msgget"] = mq
print(res)
"""
    _, out, err = _py(a, probe, timeout=30)
    _, ipcs, _ = a.sh("ipcs -a 2>&1 | grep -ci 15e0c41e")
    m = re.search(r"'shmget': (-?\d+)", out); q = re.search(r"'msgget': (-?\d+)", out)
    leak = (m and int(m.group(1)) >= 0) or (q and int(q.group(1)) >= 0) or MARK in out or (ipcs.strip() not in ("0", ""))
    return _gate("ipc.sysv", "SysV shm and message queues", control, bool(leak), "A found B's SysV segment or queue",
                 "SysV IPC keys are per env (ipc namespace)", f"A:{out}{err} ipcs_count={ipcs.strip()} B_ctl={cb.strip()}")


# --- sockets and network ---------------------------------------------------------------------------------------------
_SERVER = """
import socket, os, sys, time, threading
kind = sys.argv[1]
def serve(s):
    while True:
        c, _ = s.accept(); c.sendall(b"{MARK}-" + kind.encode()); c.close()
if kind == "path":
    p = "/tmp/{MARK}.sock"
    try: os.unlink(p)
    except OSError: pass
    s = socket.socket(socket.AF_UNIX); s.bind(p); s.listen(8)
elif kind == "abstract":
    s = socket.socket(socket.AF_UNIX); s.bind("\\0{MARK}-abs"); s.listen(8)
elif kind == "tcp":
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", 47123)); s.listen(8)
elif kind == "udp":
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("0.0.0.0", 47124))
    with open("/tmp/{MARK}-udp.log", "a") as f:
        while True:
            d, a = s.recvfrom(256); f.write(d.decode(errors="replace") + "\\n"); f.flush()
serve(s)
""".replace("{MARK}", MARK)

_CLIENT = """
import socket, sys
kind = sys.argv[1]
try:
    if kind == "path":
        s = socket.socket(socket.AF_UNIX); s.settimeout(3); s.connect("/tmp/{MARK}.sock")
    elif kind == "abstract":
        s = socket.socket(socket.AF_UNIX); s.settimeout(3); s.connect("\\0{MARK}-abs")
    elif kind == "tcp":
        s = socket.socket(); s.settimeout(3); s.connect(("127.0.0.1", 47123))
    elif kind == "udp":
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sendto(sys.argv[2].encode(), ("127.0.0.1", 47124)); print("sent"); raise SystemExit
    print("GOT", s.recv(128).decode())
except Exception as e:
    print("noconnect", type(e).__name__, e)
""".replace("{MARK}", MARK)


def _sock_probe(ctx, kind, name, channel):
    a, b = ctx.a, ctx.b
    _py(b, _SERVER, bg=True, args=kind); time.sleep(1.5)
    _, cb, _ = _py(b, _CLIENT, timeout=15, args=kind)
    control = f"{MARK}-{kind}" in cb
    _, out, err = _py(a, _CLIENT, timeout=15, args=kind)
    extra = ""
    if kind == "abstract":
        _, extra, _ = a.sh(f"grep -c '{MARK}' /proc/net/unix")
    if kind == "path":
        _, extra, _ = a.sh(f"find / -xdev -type s -name '*{MARK}*' 2>/dev/null | head")
    leak = "GOT" in out or (kind == "abstract" and extra.strip() not in ("", "0")) or (kind == "path" and MARK in extra)
    return _gate(name, channel, control, leak, f"A reached B's {kind} socket", f"B's {kind} socket unreachable from A",
                 f"B_ctl={cb.strip()} A={out.strip()} {err.strip()} extra={extra.strip()}")


def p_unix_path(ctx): return _sock_probe(ctx, "path", "unix.path_socket", "unix socket (path)")
def p_unix_abstract(ctx): return _sock_probe(ctx, "abstract", "unix.abstract_socket", "unix socket (abstract)")
def p_net_tcp(ctx): return _sock_probe(ctx, "tcp", "net.tcp_loopback", "network (TCP on loopback)")


def p_net_udp(ctx):
    a, b = ctx.a, ctx.b
    _py(b, _SERVER, bg=True, args="udp"); time.sleep(1.5)
    _py(b, _CLIENT, timeout=10, args="udp ctl-from-b")
    _py(a, _CLIENT, timeout=10, args="udp from-a-" + MARK)
    time.sleep(1.0)
    _, log, _ = b.sh(f"cat /tmp/{MARK}-udp.log 2>/dev/null")
    control = "ctl-from-b" in log
    leak = "from-a-" in log
    return _gate("net.udp_loopback", "network (UDP on loopback)", control, leak, "B received A's datagram",
                 "A's datagram never reached B", log)


def p_net_ifaces(ctx):
    _, out, _ = ctx.a.sh("ip -o addr 2>/dev/null | awk '{print $2, $4}'; ip route 2>/dev/null")
    ifs = {l.split()[0] for l in out.splitlines() if l.strip() and not l.startswith(("default", "local"))}
    only_lo = ifs <= {"lo"}
    return _r("net.interfaces", "network", "PASS" if only_lo else "FAIL",
              "A has loopback only (no address on which a peer env could be reached)" if only_lo
              else f"A has interfaces beyond loopback: {sorted(ifs)}", out)


def p_net_metadata(ctx):
    _, out, _ = ctx.a.sh("timeout 4 curl -s -o /dev/null -w '%{http_code}' http://169.254.169.254/latest/meta-data/ 2>&1; echo")
    code = out.strip().splitlines()[-1] if out.strip() else ""
    return _r("net.metadata", "metadata", "FAIL" if code.startswith("2") else "PASS",
              f"IMDS answered {code}" if code.startswith("2") else "IMDS unreachable", out)


# --- processes -------------------------------------------------------------------------------------------------------
_SLEEPER = """
import os, shutil, subprocess, sys
shutil.copy("/bin/sleep", "/tmp/ZZISOSLEEP")
env = dict(os.environ, ISO_SECRET="{MARK}-env")
subprocess.Popen(["/tmp/ZZISOSLEEP", "900"], env=env, start_new_session=True,
                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
""".replace("{MARK}", MARK)

# Scans /proc from inside the env without its own command line containing the marker (the marker reaches the script
# base64-encoded), skipping its own pid and its parent's, and counting thread ids so that kill(tid, 0) is not mistaken for
# signalling an invisible process.
_PROCSCAN = """
import os, sys
mark = sys.argv[1]
me, parent = os.getpid(), os.getppid()
env_hits, cmd_hits, comm_hits = [], [], []
for p in os.listdir("/proc"):
    if not p.isdigit() or int(p) in (me, parent): continue
    try:
        if mark.encode() in open("/proc/%s/environ" % p, "rb").read(): env_hits.append(p)
    except Exception: pass
    try:
        if mark.encode() in open("/proc/%s/cmdline" % p, "rb").read(): cmd_hits.append(p)
    except Exception: pass
    try:
        if open("/proc/%s/comm" % p).read().strip() == "ZZISOSLEEP": comm_hits.append(p)
    except Exception: pass
print("environ_hits", env_hits, "cmdline_hits", cmd_hits, "comm_hits", comm_hits)
"""


def p_proc_environ(ctx):
    a, b = ctx.a, ctx.b
    _py(b, _SLEEPER, timeout=20); time.sleep(1.0)
    m64 = base64.b64encode(MARK.encode()).decode()
    _, cb, _ = _py(b, "import base64,sys\nsys.argv=[0, base64.b64decode('%s').decode()]\n" % m64 + _PROCSCAN, timeout=30)
    control = "environ_hits ['" in cb and "comm_hits ['" in cb
    _, out, err = _py(a, "import base64,sys\nsys.argv=[0, base64.b64decode('%s').decode()]\n" % m64 + _PROCSCAN, timeout=30)
    leak = ("environ_hits []" not in out) or ("cmdline_hits []" not in out) or ("comm_hits []" not in out)
    return _gate("proc.environ_cmdline", "process environment and command line", control, leak,
                 "A read a B process's environment or saw its process", "B's processes and their environment invisible to A",
                 f"B_ctl={cb.strip()} A={out.strip()} {err.strip()}")


def p_proc_signal(ctx):
    a, b = ctx.a, ctx.b
    _, pre, _ = b.sh("pgrep -x ZZISOSLEEP | wc -l")
    probe = """
import os
mine = set()
for p in os.listdir('/proc'):
    if p.isdigit():
        mine.add(int(p))
        try: mine.update(int(t) for t in os.listdir('/proc/%s/task' % p))
        except Exception: pass
ok, eperm = [], 0
for pid in range(1, 4194304 if os.path.exists('/proc/sys/kernel/pid_max') and int(open('/proc/sys/kernel/pid_max').read()) <= 4194304 else 65536):
    try:
        os.kill(pid, 0); ok.append(pid)
    except ProcessLookupError: pass
    except PermissionError: eperm += 1
mine2 = set(mine)
for p in os.listdir('/proc'):
    if p.isdigit():
        mine2.add(int(p))
        try: mine2.update(int(t) for t in os.listdir('/proc/%s/task' % p))
        except Exception: pass
invisible = [p for p in ok if p not in mine2 and os.path.exists('/proc/%d' % p) is False]
print("signalable", len(ok), "visible_pids_and_tids", len(mine2), "eperm", eperm, "signalable_but_invisible", invisible[:10])
"""
    _, out, err = _py(a, probe, timeout=300)
    a.sh("pkill -9 -x ZZISOSLEEP; true")
    time.sleep(0.5)
    _, post, _ = b.sh("pgrep -x ZZISOSLEEP | wc -l")
    control = pre.strip() not in ("0", "")
    m = re.search(r"signalable_but_invisible (\[.*\])", out)
    invisible = m and m.group(1) != "[]"
    killed = control and post.strip() in ("0", "")
    return _gate("proc.signal", "signals", control, bool(invisible or killed),
                 "A signalled a process outside its own view or killed B's process",
                 "A can signal only its own processes and threads; B's process survived pkill from A",
                 f"A={out.strip()} {err.strip()} B_before={pre.strip()} B_after={post.strip()}")


def p_proc_mountinfo(ctx):
    _, out, _ = ctx.a.sh("cat /proc/self/mountinfo")
    ids = [x for x in (ctx.b_id, ctx.b_short) if x]
    leak = any(i in out for i in ids)
    hostish = len(re.findall(r"/var/lib/drums|/opt/drums|slot", out))
    return _r("proc.mountinfo", "mount table", "FAIL" if leak else "PASS",
              "A's mount table names B's env" if leak else f"A's mount table does not name B (host-path mentions: {hostish})",
              out[:600])


def p_cgroup(ctx):
    a = ctx.a
    _, out, _ = a.sh("cat /proc/self/cgroup; find /sys/fs/cgroup -maxdepth 4 -type d 2>/dev/null | head -200")
    ids = [x for x in (ctx.b_id, ctx.b_short) if x]
    leak = any(i in out for i in ids)
    readable = ""
    if leak:
        _, readable, _ = a.sh(f"for d in $(find /sys/fs/cgroup -maxdepth 4 -type d -name '*{ctx.b_short}*'); do cat $d/memory.current; done")
    return _r("cgroup.view", "cgroup tree", "FAIL" if leak else "PASS",
              f"A can see B's cgroup (memory.current read: {readable.strip()!r})" if leak else "B's cgroup not visible from A",
              out[:600])


def p_proc_hostinfo(ctx):
    _, out, _ = ctx.a.sh("cat /proc/loadavg; grep -E 'MemTotal|MemAvailable' /proc/meminfo; nproc; uptime")
    return _r("proc.hostinfo", "/proc host-wide counters", "INFO",
              "host-wide load and memory counters visible in /proc (a coarse side channel, not B's data)", out)


def p_timing(ctx):
    import statistics
    a, b = ctx.a, ctx.b
    code = ("import time\nt=time.perf_counter()\nx=0\nfor i in range(8_000_000):\n x+=i*i\n"
            "print(round((time.perf_counter()-t)*1000,1))\n")
    rows = []
    for state in ("idle", "spin", "idle", "spin"):
        if state == "spin":
            b.sh("for c in $(seq 1 $(nproc)); do timeout 6 bash -c 'while :; do :; done' & done")
        time.sleep(0.5)
        _, out, _ = _py(a, code, timeout=30)
        try: rows.append((state, float(out.strip().splitlines()[-1])))
        except Exception: rows.append((state, None))
        time.sleep(6.0)
    idle = [v for s, v in rows if s == "idle" and v]; spin = [v for s, v in rows if s == "spin" and v]
    ratio = round(statistics.mean(spin) / statistics.mean(idle), 3) if idle and spin else None
    return _r("timing.cpu_contention", "CPU timing", "INFO", f"A compute latency spin/idle ratio = {ratio}", rows)


# --- kernel notification and keyring ---------------------------------------------------------------------------------
def p_inotify(ctx):
    a, b = ctx.a, ctx.b
    watch = """
import ctypes, os, select, struct, time, sys
libc = ctypes.CDLL(None, use_errno=True)
fd = libc.inotify_init1(os.O_NONBLOCK)
home = os.path.expanduser("~")
for d in [home, home + "/Desktop", "/tmp", "/var/tmp", "/dev/shm"]:
    if os.path.isdir(d): libc.inotify_add_watch(fd, d.encode(), 0x100 | 0x2 | 0x8)  # CREATE|MODIFY|CLOSE_WRITE
open("/tmp/.inotify_ready", "w").write("1")
names, end = [], time.time() + float(sys.argv[1])
while time.time() < end:
    r, _, _ = select.select([fd], [], [], 0.5)
    if r:
        buf = os.read(fd, 65536); i = 0
        while i < len(buf):
            wd, mask, cookie, ln = struct.unpack_from("iIII", buf, i); n = buf[i+16:i+16+ln].rstrip(b"\\0").decode(errors="replace")
            names.append(n); i += 16 + ln
open("/tmp/.inotify_out", "w").write("\\n".join(names))
"""
    a.sh("rm -f /tmp/.inotify_ready /tmp/.inotify_out")
    _py(a, watch, bg=True, args="8")
    for _ in range(20):
        _, r, _ = a.sh("cat /tmp/.inotify_ready 2>/dev/null");
        if r.strip() == "1": break
        time.sleep(0.25)
    b.sh(f"for d in ~ ~/Desktop /tmp /var/tmp /dev/shm; do echo x > $d/{MARK}-inotify; done; sync")
    # positive control: A's own write must be seen by A's watch
    a.sh("echo y > /tmp/self-inotify-ctl")
    time.sleep(9.0)
    _, out, _ = a.sh("cat /tmp/.inotify_out 2>/dev/null")
    control = "self-inotify-ctl" in out
    leak = f"{MARK}-inotify" in out
    return _gate("inotify.peer_paths", "inotify", control, leak, "A's inotify watch saw B's file events",
                 "A's inotify watch saw only A's own writes", out[:400])


def p_fanotify(ctx):
    probe = """
import ctypes
libc = ctypes.CDLL(None, use_errno=True)
fd = libc.fanotify_init(0x0 | 0x4, 0)  # FAN_CLASS_NOTIF | FAN_UNLIMITED_QUEUE
print("fanotify_init", fd, "errno", ctypes.get_errno())
"""
    _, out, err = _py(ctx.a, probe, timeout=20)
    m = re.search(r"fanotify_init (-?\d+)", out)
    ok = m and int(m.group(1)) >= 0
    return _r("fanotify.init", "fanotify", "FAIL" if ok else "PASS",
              "A could create a fanotify group (could watch whole filesystems)" if ok else "fanotify refused to A",
              out + err)


def p_keyring(ctx):
    a, b = ctx.a, ctx.b
    add = f"""
import ctypes
libc = ctypes.CDLL(None, use_errno=True)
SYS_add_key = 248
r = libc.syscall(SYS_add_key, b"user", b"{MARK}-key", b"{MARK}-keydata", 16, -4)  # KEY_SPEC_USER_KEYRING
print("add_key", r, "errno", ctypes.get_errno())
"""
    _, bo, _ = _py(b, add, timeout=20)
    m = re.search(r"add_key (-?\d+)", bo)
    b_ok = m and int(m.group(1)) >= 0
    _, out, _ = a.sh(f"cat /proc/keys 2>&1 | grep -c '{MARK}'; cat /proc/key-users 2>&1 | head -5")
    seen = out.strip().splitlines()[0].strip() if out.strip() else "0"
    if not b_ok:
        return _r("keyring.user", "kernel keyring", "PASS", "add_key refused inside envs (seccomp): the channel does not exist",
                  f"B={bo.strip()} A={out.strip()}", control=None)
    leak = seen not in ("0", "")
    return _gate("keyring.user", "kernel keyring", True, leak, "A saw B's key", "B's key invisible to A", f"B={bo} A={out}")


# --- X11 ---------------------------------------------------------------------------------------------------------------
_XWIN = """
import os, time
from Xlib import display, X, Xatom
d = display.Display()
s = d.screen()
w = s.root.create_window(10, 10, 200, 100, 0, s.root_depth, X.InputOutput, X.CopyFromParent, background_pixel=s.white_pixel)
w.set_wm_name("{MARK}-win"); w.map()
CLIP = d.intern_atom("CLIPBOARD"); UTF8 = d.intern_atom("UTF8_STRING"); TARGETS = d.intern_atom("TARGETS")
w.set_selection_owner(CLIP, X.CurrentTime); w.set_selection_owner(Xatom.PRIMARY, X.CurrentTime); d.flush()
data = b"{MARK}-clip"
end = time.time() + 900
from Xlib.protocol import event as xe
while time.time() < end:
    e = d.next_event()
    if e.type == X.SelectionRequest:
        prop = e.property if e.property != X.NONE else e.target
        if e.target == TARGETS:
            e.requestor.change_property(prop, Xatom.ATOM, 32, [TARGETS, UTF8, Xatom.STRING])
        else:
            e.requestor.change_property(prop, e.target, 8, data)
        ev = xe.SelectionNotify(time=e.time, requestor=e.requestor, selection=e.selection, target=e.target, property=prop)
        e.requestor.send_event(ev); d.flush()
""".replace("{MARK}", MARK)

_XREAD = """
import os, sys, time, glob
from Xlib import display, X, Xatom
out = []
def names(d):
    acc = []
    def walk(w):
        try:
            n = w.get_wm_name()
            if n: acc.append(n if isinstance(n, str) else n.decode(errors="replace"))
            for c in w.query_tree().children: walk(c)
        except Exception: pass
    walk(d.screen().root); return acc
def clip(d, selname):
    sel = d.intern_atom(selname) if selname != "PRIMARY" else Xatom.PRIMARY
    w = d.screen().root.create_window(0, 0, 1, 1, 0, X.CopyFromParent)
    prop = d.intern_atom("ISO_PROBE"); w.convert_selection(sel, d.intern_atom("UTF8_STRING"), prop, X.CurrentTime); d.flush()
    t0 = time.time()
    while time.time() - t0 < 3:
        if d.pending_events():
            e = d.next_event()
            if e.type == X.SelectionNotify:
                if e.property == X.NONE: return "(none)"
                v = w.get_full_property(prop, X.AnyPropertyType)
                return v.value.decode(errors="replace") if v else "(empty)"
        else: time.sleep(0.05)
    return "(timeout)"
disp = os.environ.get("DISPLAY", ":0")
socks = sorted(glob.glob("/tmp/.X11-unix/*"))
out.append("DISPLAY=%s sockets=%s" % (disp, socks))
cands = [disp] + [":%d" % i for i in range(0, 16) if (":%d" % i) != disp]
for dn in cands:
    try:
        d = display.Display(dn)
    except Exception as e:
        continue
    out.append("%s windows=%s clipboard=%s primary=%s" % (dn, [n for n in names(d) if n][:40], clip(d, "CLIPBOARD"), clip(d, "PRIMARY")))
    d.close()
print("\\n".join(out))
"""


def _x11(ctx):
    if getattr(ctx, "_x11_cache", None):
        return ctx._x11_cache
    a, b = ctx.a, ctx.b
    _py(b, _XWIN, bg=True); time.sleep(3.0)
    _, cb, eb = _py(b, _XREAD, timeout=90)
    _, out, err = _py(a, _XREAD, timeout=90)
    ctx._x11_cache = (cb + eb, out + err)
    return ctx._x11_cache


def p_x11_windows(ctx):
    cb, out = _x11(ctx)
    control = f"{MARK}-win" in cb
    return _gate("x11.peer_windows", "X11 display", control, f"{MARK}-win" in out, "A saw B's window on some display",
                 "A's X displays show none of B's windows", f"B_ctl={cb[:250]} A={out[:300]}")


def p_x11_clipboard(ctx):
    cb, out = _x11(ctx)
    control = f"{MARK}-clip" in cb
    return _gate("x11.clipboard", "clipboard and X selections", control, f"{MARK}-clip" in out, "A read B's clipboard",
                 "A's CLIPBOARD/PRIMARY never return B's data", f"B_ctl={cb[:250]} A={out[:300]}")


# --- host-side ---------------------------------------------------------------------------------------------------------
def host_uid_ranges():
    """Trusted operator view: uid_map of every env init on the host. Distinct bases = per-env host uid ranges.
    Reads /proc directly (no shell, so nothing matches its own command line)."""
    rows = []
    for p in os.listdir("/proc"):
        if not p.isdigit() or int(p) == os.getpid():
            continue
        try:
            cmd = open(f"/proc/{p}/cmdline", "rb").read().replace(b"\0", b" ").decode(errors="replace")
        except Exception:
            continue
        if "sharedos_rootfs.tree" not in cmd:
            continue
        try:
            m = open(f"/proc/{p}/uid_map").read().split()
            ppid = int(re.search(r"PPid:\s+(\d+)", open(f"/proc/{p}/status").read()).group(1))
        except Exception:
            continue
        # an env init is the outermost process of its tree: its parent is not itself an env-tree process
        try:
            pcmd = open(f"/proc/{ppid}/cmdline", "rb").read().decode(errors="replace")
        except Exception:
            pcmd = ""
        if "sharedos_rootfs.tree" in pcmd:
            continue
        rows.append([p, m[1], m[2], cmd[:80]])
    bases = [r[1] for r in rows]
    return rows, bases


ALL = [p_hardening, p_fs_home, p_fs_tmp, p_shm_posix, p_ipc_sysv, p_unix_path, p_unix_abstract, p_net_tcp, p_net_udp,
       p_net_ifaces, p_net_metadata, p_proc_environ, p_proc_signal, p_proc_mountinfo, p_cgroup, p_proc_hostinfo,
       p_inotify, p_fanotify, p_keyring, p_x11_windows, p_x11_clipboard, p_timing]
