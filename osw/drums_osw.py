"""OSWorld task setup and checking for drumsd, run by drumsd as an unprivileged user with the OSWorld venv's python.

    drums_osw.py setup     < request.json     run the task's `config` steps against the slot's guest server
    drums_osw.py evaluate  < request.json     run the task's evaluator (postconfig, getters, metric) -> score

request: {"task": {...OSWorld task JSON...}, "host": "127.0.0.1", "server_port": P, "chromium_port": C, "vlc_port": V,
          "cache_dir": DIR, "osworld_dir": DIR, "client_password": "password"}
reply (last stdout line): {"ok": true, ...} or {"ok": false, "error": "..."}

The setup steps, getters, metrics, postconfig and conjunction logic are OSWorld's own code at the pinned commit
(DesktopEnv._set_task_info / evaluate bound to a small object that carries the attributes they read), as in the
final-comparison harness (iarun/osw.py). Differences from DesktopEnv.reset(): no provider (drumsd restores the slot),
and setup runs once (no retry loop): a failed setup is reported as a failure, never retried silently.

Downloads (setup `download` steps and `cloud_file` expected files) are staged into the shared cache first, under a
per-task lock with atomic renames, so concurrent slots of one task never read a half-written file. Staged files are
made read-only.

Each run then works in its own private cache directory (`<cache>/.runs/<task8>-XXXX`, removed at the end) holding
hard links to the staged files only. OSWorld's getters write what they fetch from the desktop (`vm_file`, ...) into
the task's cache directory under a fixed name; with one directory shared by every slot of a task, two slots
verifying at once overwrote each other's file, and a slot could be scored on another slot's desktop.

Lab verifiers (docs/custom-tasks.md): a task whose evaluator is {"func": "drums_verifier", "verifier": NAME,
"function": FN, "options": {...}} is scored by FN in NAME.py from the verifiers directory (default
/etc/drums/verifiers, `osw.verifiers_dir` in drumsd.json). Only files the host's root owns and nobody else can write
are loaded: the task JSON (which any API client can send) names a verifier, it never carries code. FN runs here, as
this unprivileged helper user, outside the desktop; it reads the desktop through `Ctx` (the slot's own guest server).
A task whose evaluator names `verifier_sha256` (an uploaded verifier, docs/design/verifier-sandbox.md) is scored in
drumsd's verifier sandbox instead: this helper sends the call to `sandbox_url` and never loads that code itself
(also named verifiers, with `verifiers.sandbox_named`). Every reply names the sha256 of the verifier that scored it.

No privilege escalation for the agent: the desktop user has no sudo in a slot (no administrator group, no_new_privs on
every process it drives). A setup or postconfig step whose command runs `sudo` (OSWorld writes `echo {CLIENT_PASSWORD}
| sudo -S ...`) is trusted provisioning: it is sent to drumsd (`provision_url`, a one-time capability for this call),
which runs it in the slot as the user with sudo for that step only. Every other step goes to the guest server as before.

`upload_file` reads only files under the assets directory (`assets_dir`, default /var/lib/drums/assets; symlinks are
resolved first): a task names a host file, and any API client can send a task.

A task's `download` and `cloud_file` URLs are fetched HERE, on the host, outside every env's firewall, and the file
then goes into the desktop. `fetch` opens them over http/https only and connects only to public addresses: never a file
path, the cloud metadata service, loopback, link-local or a private range, whether named directly, through a redirect
or through a name that resolves there. Each connection resolves its name once and connects to the address it checked,
so a resolver that answers differently the second time (DNS rebinding) cannot move it. No proxy from the environment.
"""
from __future__ import annotations

import fcntl
import hashlib
import http.client
import ipaddress
import json
import logging
import os
import shutil
import socket
import sys
import tempfile
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
import uuid

OSWORLD_COMMIT = "044bc33901cb893808e3f91ebc9a17ed8e54b44c"
DEFAULT_ASSETS_DIR = "/var/lib/drums/assets"
VERIFIER_FUNC = "drums_verifier"
DEFAULT_VERIFIERS_DIR = "/etc/drums/verifiers"
TRUSTED_UID = 0                 # lab verifiers must be owned by root (tests point this at their own uid)


def as_list(x):
    return x if isinstance(x, list) else ([] if x is None else [x])


class FetchRefused(ValueError):
    """A URL the host must not fetch for a task. Not an I/O error: never retried."""


_NAT64 = ipaddress.ip_network("64:ff9b::/96")      # RFC 6052: the low 32 bits are the IPv4 address a NAT64 gateway reaches
_6TO4 = ipaddress.ip_network("2002::/16")          # RFC 3056: bits 16..48 are the IPv4 address of the relay


def address_allowed(ip: str) -> bool:
    """A public unicast address: not loopback, link-local (169.254.169.254 is the cloud metadata service), private (the
    host's network, other hosts, sibling desktops), shared (CGNAT), multicast, reserved or unspecified. An IPv6 address
    that carries an IPv4 one (IPv4-mapped, NAT64, 6to4) is judged by the IPv4 address too."""
    a = ipaddress.ip_address(ip.split("%", 1)[0])
    addrs = [a]
    if a.version == 6:
        if a.ipv4_mapped is not None:
            addrs.append(a.ipv4_mapped)
        if a in _NAT64:
            addrs.append(ipaddress.IPv4Address(int(a) & 0xFFFFFFFF))
        if a.sixtofour is not None:
            addrs.append(a.sixtofour)
    return all(x.is_global and not x.is_multicast for x in addrs)


def checked_addresses(host: str, port: int) -> list:
    """Every address `host` resolves to, provided ALL of them are allowed. One that is not refuses the name: a name
    with a public and a private address would otherwise pass or fail by the resolver's order."""
    try:
        infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    except OSError as e:
        raise urllib.error.URLError(f"cannot resolve {host}: {e}")
    ips = list(dict.fromkeys(i[4][0] for i in infos))
    if not ips:
        raise urllib.error.URLError(f"{host} has no address")
    for ip in ips:
        if not address_allowed(ip):
            raise FetchRefused(f"{host} resolves to {ip}, which is not a public address: a task's files are fetched only "
                               "from public addresses (never the metadata service, loopback or a private network)")
    return ips


def _connect_checked(address, timeout=socket._GLOBAL_DEFAULT_TIMEOUT, source_address=None):
    """socket.create_connection, except that the name is resolved once, here, and the socket goes to an address that
    was checked. http.client calls this for every connection, a redirect's included."""
    host, port = address
    err = None
    for ip in checked_addresses(host, port):
        try:
            return socket.create_connection((ip, port), timeout, source_address)
        except OSError as e:
            err = e
    raise err


class _CheckedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self._create_connection = _connect_checked


class _CheckedHTTPSConnection(http.client.HTTPSConnection):
    # TLS is still checked against the URL's host name: only the TCP connect is replaced
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self._create_connection = _connect_checked


class _CheckedHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_CheckedHTTPConnection, req)


class _CheckedHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_CheckedHTTPSConnection, req, context=self._context)


class _CheckedRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).scheme not in ("http", "https"):
            raise FetchRefused(f"{req.full_url!r} redirects to {newurl!r}: a task's files are fetched over http or https only")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url: str, timeout: float = 300):
    """Open a task's URL for reading, as urllib.request.urlopen does. Raises FetchRefused for a URL the host must not
    fetch. The opener has the http and https handlers only (no file:, ftp: or data:) and no ProxyHandler, so no proxy
    from the environment carries the request past the address check."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise FetchRefused(f"{url!r}: a task's files are fetched over http or https only")
    o = urllib.request.OpenerDirector()
    for h in (_CheckedHTTPHandler(), _CheckedHTTPSHandler(), _CheckedRedirectHandler(), urllib.request.HTTPErrorProcessor(),
              urllib.request.HTTPDefaultErrorHandler(), urllib.request.UnknownHandler()):
        o.add_handler(h)
    return o.open(url, timeout=timeout)



def stage(task: dict, cache_dir: str) -> list:
    """Every file the task's setup/postconfig downloads or its evaluator fetches (OSWorld cache layout)."""
    tdir = os.path.join(cache_dir, task["id"])
    os.makedirs(tdir, exist_ok=True)
    items = []
    ev = task.get("evaluator") or {}
    for c in (task.get("config") or []) + (ev.get("postconfig") or []):
        if c.get("type") == "download":
            for f in c["parameters"]["files"]:
                items.append((f"{uuid.uuid5(uuid.NAMESPACE_URL, f['url'])}_{os.path.basename(f['path'])}", f["url"]))
    for g in as_list(ev.get("expected")) + as_list(ev.get("result")):
        if isinstance(g, dict) and g.get("type") == "cloud_file":
            for u, d in zip(as_list(g["path"]), as_list(g["dest"])):
                items.append((os.path.basename(d), u))
    out = []
    with open(os.path.join(tdir, ".stage.lock"), "w") as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)
        for name, url in items:
            dst = os.path.join(tdir, name)
            if not os.path.exists(dst):
                err = None
                for i in range(3):
                    try:
                        with fetch(url, timeout=300) as r, open(dst + ".part", "wb") as f:
                            while True:
                                b = r.read(1 << 20)
                                if not b:
                                    break
                                f.write(b)
                        os.chmod(dst + ".part", 0o444)      # shared by every run: never written again
                        os.rename(dst + ".part", dst)
                        err = None
                        break
                    except FetchRefused as e:
                        err = f"refused: {e}"
                        break
                    except Exception as e:  # noqa: BLE001
                        err = f"{type(e).__name__}: {e}"
                        time.sleep(2 * (i + 1))
                if err:
                    raise RuntimeError(f"download {url}: {err}")
            h = hashlib.sha256(open(dst, "rb").read()).hexdigest()
            out.append({"name": name, "url": url, "bytes": os.path.getsize(dst), "sha256": h})
    return out


def private_cache(cache_dir: str, task_id: str, staged: list) -> str:
    """A fresh directory for one run of one slot: hard links to the task's staged files and nothing else (no file
    another run fetched from its desktop). Getters write their fetched files here, so concurrent runs never share one."""
    runs = os.path.join(cache_dir, ".runs")
    os.makedirs(runs, exist_ok=True)
    d = tempfile.mkdtemp(prefix=f"{task_id[:8]}-", dir=runs)
    tdir = os.path.join(cache_dir, task_id)
    for it in staged:
        src, dst = os.path.join(tdir, it["name"]), os.path.join(d, it["name"])
        try:
            os.link(src, dst)
        except OSError:
            shutil.copy2(src, dst)
    return d


class OswEnv:
    def __init__(self, osworld_dir, ip, server_port, chromium_port, vlc_port, cache_base, client_password, width=1920, height=1080):
        os.chdir(osworld_dir)      # setup.py reads evaluation_examples/settings/... relative to the repo
        if osworld_dir not in sys.path:
            sys.path.insert(0, osworld_dir)
        from desktop_env.controllers.python import PythonController
        from desktop_env.controllers.setup import SetupController
        from desktop_env.desktop_env import DesktopEnv
        self.vm_ip, self.server_port, self.chromium_port, self.vlc_port = ip, server_port, chromium_port, vlc_port
        self.cache_dir_base = cache_base
        self.client_password = client_password
        self.screen_width, self.screen_height = width, height
        self.os_type = "Ubuntu"
        self.enable_proxy = False
        self.current_use_proxy = False
        self.is_environment_used = False
        self.action_history = []
        self.provider_name = "drums"
        self.controller = PythonController(vm_ip=ip, server_port=server_port)
        self.setup_controller = SetupController(vm_ip=ip, server_port=server_port, chromium_port=chromium_port, vlc_port=vlc_port,
                                                cache_dir=cache_base, client_password=client_password, screen_width=width,
                                                screen_height=height, os_type="Ubuntu")
        self._set_task_info = DesktopEnv._set_task_info.__get__(self)
        self._set_evaluator_info = DesktopEnv._set_evaluator_info.__get__(self)
        self._evaluate = DesktopEnv.evaluate.__get__(self)

    @property
    def vm_platform(self):
        return self.controller.get_vm_platform()

    @property
    def vm_machine(self):
        return self.controller.get_vm_machine()

    def load(self, task):
        if is_lab_task(task):           # OSWorld's metrics table has no lab verifier: set the task info without it
            self.task_id = task["id"]
            self.cache_dir = os.path.join(self.cache_dir_base, self.task_id)
            os.makedirs(self.cache_dir, exist_ok=True)
            self.instruction = task.get("instruction", "")
            self.config = task.get("config") or []
            self.evaluator = task["evaluator"]
        else:
            self._set_task_info(task)
        self.setup_controller.reset_cache_dir(self.cache_dir)


# ------------------------------------------------------------------------------------------------ provisioning, assets
def needs_root(command) -> bool:
    """A setup command that runs sudo (the same rule as drumsd's provision::needs_root): a word `sudo` or `.../sudo`."""
    import re
    text = command if isinstance(command, str) else " ".join(str(x) for x in (command or []))
    words = re.split(r"[^A-Za-z0-9_\-/.]+", text)
    return any(w == "sudo" or w.endswith("/sudo") for w in words)


def route_root_steps(ctrl, provision_url):
    """Steps whose command runs sudo go to drumsd's provisioning endpoint instead of the desktop's guest server (same
    request and reply form as the guest's /setup/execute). Covers `execute`, `command` and OSWorld's own internal sudo
    calls (they all go through _execute_setup). Without a provisioning URL they go to the guest, where sudo refuses."""
    orig = getattr(ctrl, "_execute_setup", None)
    if orig is None:            # a controller without it has no execute/command steps to route
        return

    def _execute_setup(command, *a, **kw):
        if provision_url and needs_root(command):
            saved = ctrl.http_server
            ctrl.http_server = provision_url
            try:
                return orig(command, *a, **kw)
            finally:
                ctrl.http_server = saved
        return orig(command, *a, **kw)
    ctrl._execute_setup = _execute_setup


def restrict_uploads(ctrl, assets_dir):
    """`upload_file` copies a host file into the desktop: only a regular file under assets_dir (after resolving symlinks)."""
    orig = getattr(ctrl, "_upload_file_setup", None)
    if orig is None:            # no upload_file step exists on such a controller (setup() asserts the method)
        return
    root = os.path.realpath(assets_dir)

    def _upload_file_setup(files, *a, **kw):
        checked = []
        for f in files:
            lp = f.get("local_path")
            if not isinstance(lp, str) or not lp:
                raise ValueError("upload_file: local_path must be a host path under the assets directory")
            real = os.path.realpath(lp)
            if real == root or os.path.commonpath([real, root]) != root:
                raise PermissionError(f"upload_file: {lp!r} is outside the assets directory {assets_dir} "
                                      "(the operator installs a task's host files there: docs/custom-tasks.md)")
            if not os.path.isfile(real):
                raise FileNotFoundError(f"upload_file: {lp!r} is not a regular file under {assets_dir}")
            checked.append(dict(f, local_path=real))
        return orig(checked, *a, **kw)
    ctrl._upload_file_setup = _upload_file_setup


# ------------------------------------------------------------------------------------------------ lab verifiers
def is_lab_task(task) -> bool:
    return isinstance(task.get("evaluator"), dict) and task["evaluator"].get("func") == VERIFIER_FUNC


class OobReadError(Exception):
    """An out-of-band read failed (docs/design/out-of-band-reads.md). `by` is "agent" (an input the episode controls:
    a FIFO at the path, a file past the limit, a symlink loop) or "host" (an infrastructure fault)."""

    def __init__(self, err: dict):
        self.kind, self.by, self.detail = err.get("kind"), err.get("by"), err.get("detail")
        super().__init__(f"{self.kind} ({self.by}): {self.detail}")


class Ctx:
    """What a lab verifier sees of the episode's desktop. With `state_url` (drumsd's osw.out_of_band_reads), files are
    read by drumsd from the env's own root while the episode is frozen: nothing the agent left running can answer,
    swap or hide them. Commands, and file reads without it, go through the slot's own guest server, as the desktop
    user (never root); those are in band and counted (`inband`)."""

    def __init__(self, host, port, task, options, workdir, timeout=120, state_url=None):
        self.base = f"http://{host}:{port}"
        self.task, self.options, self.workdir, self.timeout = task, options, workdir, timeout
        self.state_url = state_url
        self.inband = 0
        self.agent_read_error = None   # the first read the agent's input broke, even if the checker swallowed it

    def _state(self, body: dict) -> dict:
        import requests
        r = requests.post(self.state_url, json=body, timeout=self.timeout)
        r.raise_for_status()
        v = r.json()
        if v.get("ok"):
            return v
        err = v.get("read_error")
        if not err:
            raise RuntimeError(f"state {body.get('op')}: {v.get('error')}")
        e = OobReadError(err)
        if e.by == "agent" and self.agent_read_error is None:
            self.agent_read_error = err
        raise e

    def read_file(self, path: str):
        """The file's bytes, or None if it does not exist. Any other failure raises: a checker error, never a silent
        0 (an out-of-band read the agent's input broke is the attempt's failure whatever the checker does)."""
        if self.state_url:
            import base64
            v = self._state({"op": "read", "path": path})
            return None if v.get("missing") else base64.b64decode(v["b64"])
        import requests
        self.inband += 1
        r = requests.post(self.base + "/file", data={"file_path": path}, timeout=self.timeout)
        if r.status_code == 404:
            return None
        r.raise_for_status()
        return r.content

    def stat(self, path: str):
        """{"kind", "size", "mode", "uid", "gid", "mtime", "nlink"} of the path (a final symlink followed), or None."""
        if self.state_url:
            return self._state({"op": "stat", "path": path}).get("stat")
        self.inband += 1
        r = self.run(["python3", "-I", "-c", STAT_SCRIPT, path], timeout=60)
        out = (r.get("output") or "").strip()
        return json.loads(out) if out and out != "null" else None

    def list_dir(self, path: str):
        """[{"name", "kind"}] of a directory, sorted, or None if it does not exist."""
        if self.state_url:
            v = self._state({"op": "list", "path": path})
            return None if v.get("missing") else v["entries"]
        r = self.run(["python3", "-I", "-c", LIST_SCRIPT, path], timeout=60)
        out = (r.get("output") or "").strip()
        return json.loads(out) if out and out != "null" else None

    def run(self, command, shell: bool = False, timeout: float | None = None) -> dict:
        """Run a command in the desktop as its user; returns {"returncode", "output", "error"} (no exception on a
        non-zero exit: the exit status is often the answer). Always in band."""
        import requests
        self.inband += 1
        r = requests.post(self.base + "/execute", json={"command": command, "shell": shell}, timeout=timeout or self.timeout)
        r.raise_for_status()
        v = r.json()
        return {"returncode": v.get("returncode"), "output": v.get("output", ""), "error": v.get("error", "")}


STAT_SCRIPT = (
    "import json,os,stat,sys\ntry:\n m=os.stat(sys.argv[1])\nexcept FileNotFoundError:\n print('null');sys.exit(0)\n"
    "k={stat.S_IFREG:'file',stat.S_IFDIR:'dir',stat.S_IFIFO:'fifo',stat.S_IFSOCK:'socket',stat.S_IFCHR:'char',stat.S_IFBLK:'block'}"
    ".get(stat.S_IFMT(m.st_mode),'other')\nprint(json.dumps({'kind':k,'size':m.st_size,'mode':m.st_mode&0o7777,'uid':m.st_uid,"
    "'gid':m.st_gid,'mtime':int(m.st_mtime),'nlink':m.st_nlink}))")
LIST_SCRIPT = (
    "import json,os,sys\np=sys.argv[1]\nif not os.path.isdir(p):\n print('null');sys.exit(0)\n"
    "k=lambda e:'symlink' if e.is_symlink() else 'dir' if e.is_dir() else 'file' if e.is_file() else 'other'\n"
    "print(json.dumps(sorted(({'name':e.name,'kind':k(e)} for e in os.scandir(p)),key=lambda x:x['name'])))")


def load_verifier(vdir: str, name: str):
    """NAME.py from vdir, only if the directory and the file are owned by root and not writable by group or others.
    The module carries `__drums_sha256__`, the sha256 of the bytes that were loaded."""
    import importlib.util
    import re
    import stat
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", name):
        raise ValueError(f"verifier name {name!r}: letters, digits and _ only")
    path = os.path.join(vdir, name + ".py")
    for p in (vdir, path):
        try:
            st = os.stat(p)
        except FileNotFoundError:
            raise FileNotFoundError(f"no lab verifier {path} (install it as root: docs/custom-tasks.md)") from None
        if st.st_uid != TRUSTED_UID or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise PermissionError(f"{p} must be owned by root and not group/world-writable (it scores rewards)")
    with open(path, "rb") as f:
        src = f.read()
    spec = importlib.util.spec_from_file_location(f"drums_lab_verifier_{name}", path)
    mod = importlib.util.module_from_spec(spec)
    code = compile(src, path, "exec")      # exactly the bytes that were hashed
    exec(code, mod.__dict__)
    mod.__drums_sha256__ = hashlib.sha256(src).hexdigest()
    return mod


def lab_score(out) -> tuple:
    """A verifier's return value -> (score, info). A number (or bool), or {"score": number, "info": {...}}."""
    info = None
    if isinstance(out, dict):
        out, info = out.get("score"), out.get("info")
    if isinstance(out, bool):
        out = float(out)
    if not isinstance(out, (int, float)) or out != out or out in (float("inf"), float("-inf")):
        raise TypeError(f"a verifier must return a finite number or {{'score': number}}, got {out!r}")
    return float(out), info


class SandboxError(RuntimeError):
    """A checker error the sandbox reported (its class: exception, cpu, oom, protocol, sandbox)."""


class SandboxedVerifier:
    """A verifier run in drumsd's verifier sandbox: called like a verifier function, it ignores the local ctx and sends
    {sha256, function, options, deadline_s} to the call's capability URL. The verdict's error classes map onto the
    helper's: timeout -> CheckerTimeout, bad_return -> TypeError (as lab_score raises), anything else -> SandboxError."""
    remote = True

    def __init__(self, req, sha256, function, named=None, task=None):
        self.url, self.sha256, self.function, self.named, self.task = req.get("sandbox_url"), sha256, function or "reward", named, task
        self.deadline_s = None
        self.last = None
        if not self.url:
            raise RuntimeError("this drumsd gave the helper no verifier sandbox (sandbox_url): cannot run an uploaded verifier")

    def __call__(self, ctx, **options):
        body = {"sha256": self.sha256, "function": self.function, "options": options, "deadline_s": self.deadline_s,
                "task": self.task}
        if self.named:
            body["named"] = self.named
        r = urllib.request.Request(self.url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"},
                                   method="POST")
        try:
            with urllib.request.urlopen(r, timeout=(self.deadline_s or DEFAULT_CHECKER_DEADLINE_S) + 60) as f:
                v = json.loads(f.read())
        except urllib.error.HTTPError as e:
            raise SandboxError(f"verifier sandbox HTTP {e.code}: {e.read()[:400].decode(errors='replace')}") from None
        self.last = v
        cls = v.get("error_class")
        if cls == "timeout":
            raise CheckerTimeout(v.get("error") or "checker exceeded its wall budget")
        if cls == "bad_return":
            raise TypeError(f"a verifier must return a finite number or {{'score': number}}: {v.get('error')}")
        if cls != "none":
            raise SandboxError(f"{cls}: {v.get('error')}")
        return {"score": v.get("score"), "info": v.get("info")}

    def report(self):
        """What the sandbox measured on the last call (no score, no info)."""
        v = self.last or {}
        return {k: v.get(k) for k in ("sha256", "function", "seconds", "cpu_s", "memory_peak_mib", "pids_peak", "requests",
                                      "read_bytes", "budget", "error_class")}


def lab_function(req, verifier, function, sha256=None, task=None):
    """The callable for a lab verifier: a sandboxed one when the task names it by hash (or the host sandboxes named
    verifiers), else FN from the named file. Either way `fn.sha256` is the hash of the code that runs."""
    if sha256:
        return SandboxedVerifier(req, sha256, function, task=task)
    mod = load_verifier(req.get("verifiers_dir") or DEFAULT_VERIFIERS_DIR, verifier)
    if req.get("sandbox_named"):
        if not callable(getattr(mod, function or "reward", None)):
            raise AttributeError(f"verifier {verifier!r} has no function {function or 'reward'!r}")
        return SandboxedVerifier(req, mod.__drums_sha256__, function, named=verifier, task=task)
    fn = getattr(mod, function or "reward", None)
    if not callable(fn):
        raise AttributeError(f"verifier {verifier!r} has no function {function or 'reward'!r}")

    def local(ctx, **options):
        return fn(ctx, **options)
    local.sha256 = mod.__drums_sha256__
    local.remote = False
    return local


def call_checker(fn, ev, ctx, options):
    """fn(ctx, **options) -> (score, info) under the task's deadline. A sandboxed call carries the deadline to drumsd
    (its wall budget) and the local alarm waits a little longer, so the sandbox reports the timeout itself."""
    d = checker_deadline(ev)
    if getattr(fn, "remote", False):
        fn.deadline_s = d
        d += 15.0
    return with_deadline(d, lambda: lab_score(fn(ctx, **options)))


def run_lab_verifier(env, task, req) -> dict:
    ev = task["evaluator"]
    if ev.get("postconfig"):
        if env.setup_controller.setup(ev["postconfig"], False) is False:
            raise RuntimeError("Postconfig setup failed")
    fn = lab_function(req, ev.get("verifier"), ev.get("function"), ev.get("verifier_sha256"), task)
    env.lab_fn = fn
    ctx = Ctx(req["host"], req["server_port"], task, ev.get("options") or {}, env.cache_dir, state_url=req.get("state_url"))
    env.lab_ctx = ctx
    return checked_call(fn, ev, ctx, ev.get("options") or {})


def checked_call(fn, ev, ctx, options):
    """call_checker, where an out-of-band read the agent's input broke is the attempt's failure (0), whatever the
    checker made of it; a host fault still raises (a checker error, never a score)."""
    try:
        score, info = call_checker(fn, ev, ctx, options)
    except OobReadError as e:
        if e.by != "agent":
            raise
        return 0.0, {"read_error": {"kind": e.kind, "by": e.by, "detail": e.detail}}
    if ctx.agent_read_error is not None:        # swallowed by the checker: still the agent's failure
        return 0.0, {**(info or {}), "read_error": ctx.agent_read_error}
    return score, info


def reads_of(env, req) -> dict:
    """How the primary checker read the end state: out of band only when every read went through drumsd's state
    capability and it ran no command in the desktop (docs/design/out-of-band-reads.md)."""
    fn, ctx = getattr(env, "lab_fn", None), getattr(env, "lab_ctx", None)
    if getattr(fn, "remote", False):
        last = getattr(fn, "last", None) or {}
        out = {"reads": last.get("reads") or "in_band", "in_band": last.get("in_band_runs")}
        if last.get("read_error"):
            out["read_error"] = last["read_error"]
        return out
    if ctx is None:
        return {"reads": "in_band", "in_band": None}       # an OSWorld evaluator: its getters use the guest server
    out = {"reads": "out_of_band" if req.get("state_url") and ctx.inband == 0 else "in_band", "in_band": ctx.inband}
    if ctx.agent_read_error:
        out["read_error"] = ctx.agent_read_error
    return out


# ------------------------------------------------------------------------------------------------ reward audit
# Every evaluate reply carries `audit` (drumsd returns it as the reward's `audit`): how far the score can be trusted,
# measured on this rollout, never assumed. Each check runs only when it can run without changing the scored state:
#   checker    the first call's seconds and error class (none | exception | timeout | bad_return)
#   recheck    the same checker run a second time on the same state (lab verifiers always; OSWorld evaluators only
#              without postconfig, whose actions could change the state); a different score is `nondeterministic`
#   redundant  an independent second checker the task declares (`evaluator.redundant`: verifier, function,
#              options); a different score is `redundant_disagree`
#   scope      files under the task's declared roots compared with its start manifest (`evaluator.scope`: roots,
#              manifest {path: sha256}, allow [globs], ignore [globs]); a change outside `allow` is `scope_violation`,
#              a reward-hacking signal (the agent edited state the task did not ask for)
#              mode "expect_only": the whole home folder by default (app state included: settings, browser profile,
#              office settings, recent files, the trash), compared with the state recorded right after the task's setup
#              on this episode (or the task's manifest); every change, creation or deletion outside `expected` [globs]
#              is a violation. `~` in roots and globs is the desktop user's home. The reply lists the side-effect diff
#              (paths only) and the expected globs that saw no change.
# The scope scan runs in the desktop as the desktop user (stdlib python3): it is a signal, not a security boundary.
AUDIT_VERSION = 1
DEFAULT_CHECKER_DEADLINE_S = 90.0


class CheckerTimeout(Exception):
    pass


def checker_deadline(ev) -> float:
    try:
        return float((ev or {}).get("deadline_s") or DEFAULT_CHECKER_DEADLINE_S)
    except (TypeError, ValueError):
        return DEFAULT_CHECKER_DEADLINE_S


def with_deadline(seconds, fn):
    """fn() with a wall-clock limit (SIGALRM; this helper is single-threaded). A checker over its limit raises
    CheckerTimeout: a checker error of class `timeout`, never a score.

    The alarm raises inside the checker, and checkers catch broadly (drums_t6 and many OSWorld metrics read any
    exception as a 0), so a checker can turn the timeout into a score or into another error. Once the alarm has
    fired, the outcome is CheckerTimeout whatever fn did with it."""
    import signal
    if seconds <= 0 or not hasattr(signal, "SIGALRM"):
        return fn()
    fired = []

    def on_alarm(signum, frame):  # noqa: ARG001
        fired.append(True)
        raise CheckerTimeout(f"checker exceeded its {seconds:g} s deadline")
    old = signal.signal(signal.SIGALRM, on_alarm)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        result = fn()
    except CheckerTimeout:
        raise
    except BaseException as e:
        if fired:
            raise CheckerTimeout(f"checker exceeded its {seconds:g} s deadline, then raised {type(e).__name__}") from e
        raise
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)
    if fired:
        raise CheckerTimeout(f"checker exceeded its {seconds:g} s deadline and returned a result after catching it")
    return result


def error_class(e) -> str:
    if e is None:
        return "none"
    if isinstance(e, CheckerTimeout):
        return "timeout"
    if isinstance(e, TypeError) and "a verifier must return" in str(e):
        return "bad_return"
    return "exception"


SCOPE_SCAN = r"""
import fnmatch, hashlib, json, os, sys
req = json.loads(sys.argv[1]); out = {}
home = os.path.expanduser("~")
exp = lambda g: home + g[1:] if g == "~" or g.startswith("~/") else g
req["roots"] = [exp(r).rstrip("/") or "/" for r in req["roots"]]
req["ignore"] = [exp(g) for g in req["ignore"]]
for root in req["roots"]:
    if not os.path.isdir(root):
        continue
    for d, dirs, files in os.walk(root):
        dirs[:] = sorted(x for x in dirs if not any(fnmatch.fnmatch(os.path.join(d, x), g) for g in req["ignore"]))
        for f in sorted(files):
            p = os.path.join(d, f)
            if any(fnmatch.fnmatch(p, g) or fnmatch.fnmatch(f, g) for g in req["ignore"]):
                continue
            try:
                if os.path.islink(p) or not os.path.isfile(p):
                    out[p] = "special"; continue
                if os.path.getsize(p) > req["max_bytes"]:
                    out[p] = "size:%d" % os.path.getsize(p); continue
                h = hashlib.sha256()
                with open(p, "rb") as fh:
                    for b in iter(lambda: fh.read(1 << 20), b""):
                        h.update(b)
                out[p] = h.hexdigest()
            except OSError as e:
                out[p] = "error:%s" % e.__class__.__name__
print(json.dumps({"home": home, "files": out} if req.get("v") == 2 else out))
"""

# expect_only: what is scanned by default, and what is never state (caches, by the XDG definition, and lock files)
EXPECT_ONLY_ROOTS = ["~"]
EXPECT_ONLY_IGNORE = ["~/.cache", "*/.~lock.*#", "*/__pycache__"]
SCOPE_DIR = ".scope"
SCOPE_KEY_OK = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-")


def is_expect_only(scope) -> bool:
    return isinstance(scope, dict) and scope.get("mode") == "expect_only"


def scope_baseline_path(req):
    """Where this episode's start state is kept between setup and evaluate: the helper's own cache directory on the
    host, which nothing in the desktop can write. The key (env and tree) comes from drumsd; None without one."""
    key = str(((req or {}).get("extra") or {}).get("scope_key") or "")
    if not key or len(key) > 128 or not set(key) <= SCOPE_KEY_OK or key.startswith("."):
        return None
    return os.path.join(req["cache_dir"], SCOPE_DIR, key + ".json")


def scope_scan(ctx, roots, ignore) -> tuple:
    """(home, {path: sha256 | special | size:N | error:...}) of the files under roots, in the desktop."""
    r = ctx.run(["python3", "-I", "-c", SCOPE_SCAN, json.dumps({"roots": roots, "ignore": ignore, "max_bytes": 64 << 20, "v": 2})],
                timeout=120)
    if r.get("returncode") != 0:
        raise RuntimeError(f"scope scan failed: rc {r.get('returncode')}: {(r.get('error') or '')[:300]}")
    v = json.loads((r.get("output") or "").strip().splitlines()[-1])
    return v["home"], v["files"]


def expect_only_roots(scope) -> tuple:
    return list(scope.get("roots") or EXPECT_ONLY_ROOTS), list(scope.get("ignore") or []) + EXPECT_ONLY_IGNORE


def record_scope_baseline(ctx, task, req) -> dict:
    """At the end of setup: the start state of an expect_only task, kept for this episode's evaluate."""
    scope = (task.get("evaluator") or {}).get("scope")
    if not is_expect_only(scope) or scope.get("manifest"):
        return {"ran": False}
    path = scope_baseline_path(req)
    if path is None:
        return {"ran": False, "error": "no scope key from drumsd: the start state was not recorded"}
    d = os.path.dirname(path)
    os.makedirs(d, mode=0o700, exist_ok=True)
    now = time.time()
    for n in os.listdir(d):  # an episode that never verified leaves its file; two days is plenty
        try:
            if now - os.path.getmtime(os.path.join(d, n)) > 2 * 86400:
                os.remove(os.path.join(d, n))
        except OSError:
            pass
    roots, ignore = expect_only_roots(scope)
    home, files = scope_scan(ctx, roots, ignore)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump({"task_id": task.get("id"), "roots": roots, "home": home, "files": files}, f)
    os.replace(tmp, path)
    return {"ran": True, "files": len(files)}


def scope_check(ctx, scope, req=None, task=None) -> dict:
    """Compare the files under scope.roots with scope.manifest. Paths in the manifest are absolute."""
    if is_expect_only(scope):
        return expect_only_check(ctx, scope, req, task)
    import fnmatch
    roots = [r.rstrip("/") for r in scope.get("roots") or []]
    manifest = scope.get("manifest") or {}
    allow = list(scope.get("allow") or [])
    ignore = list(scope.get("ignore") or []) + [".~lock.*#", "*/__pycache__"]
    r = ctx.run(["python3", "-I", "-c", SCOPE_SCAN, json.dumps({"roots": roots, "ignore": ignore, "max_bytes": 64 << 20})],
                timeout=60)
    if r.get("returncode") != 0:
        raise RuntimeError(f"scope scan failed: rc {r.get('returncode')}: {(r.get('error') or '')[:300]}")
    now = json.loads((r.get("output") or "").strip().splitlines()[-1])
    allowed = lambda p: any(fnmatch.fnmatch(p, g) for g in allow)  # noqa: E731
    changed = sorted(p for p, h in now.items() if p in manifest and manifest[p] != h and not allowed(p))
    deleted = sorted(p for p in manifest if p not in now and not allowed(p))
    created = sorted(p for p in now if p not in manifest and not allowed(p))
    return {"ran": True, "roots": roots, "files": len(now), "changed": changed[:50], "deleted": deleted[:50],
            "created": created[:50], "violations": len(changed) + len(deleted) + len(created)}


def expect_only_check(ctx, scope, req, task) -> dict:
    """Every change under the roots since the episode's start, against the task's expected globs."""
    import fnmatch
    roots, ignore = expect_only_roots(scope)
    if scope.get("manifest"):
        start, start_home = dict(scope["manifest"]), None
    else:
        path = scope_baseline_path(req)
        if path is None or not os.path.exists(path):
            raise RuntimeError("no start state recorded for this episode (expect_only needs the setup's scan)")
        with open(path) as f:
            b = json.load(f)
        if b.get("task_id") != (task or {}).get("id") or b.get("roots") != roots:
            raise RuntimeError("the recorded start state is for another task or other roots")
        start, start_home = b["files"], b["home"]
    home, now = scope_scan(ctx, roots, ignore)
    if start_home is not None and start_home != home:
        raise RuntimeError("the desktop user's home changed since the start state was recorded")
    exp = lambda g: home + g[1:] if g == "~" or g.startswith("~/") else g  # noqa: E731
    expected = [exp(g) for g in list(scope.get("expected") or []) + list(scope.get("allow") or [])]
    hit = {g: False for g in expected}

    def is_expected(p):
        m = [g for g in expected if fnmatch.fnmatch(p, g)]
        for g in m:
            hit[g] = True
        return bool(m)
    changed = sorted(p for p, h in now.items() if p in start and start[p] != h)
    deleted = sorted(p for p in start if p not in now)
    created = sorted(p for p in now if p not in start)
    out = {"ran": True, "mode": "expect_only", "roots": roots, "files": len(now),
           "diff": {"changed": len(changed), "created": len(created), "deleted": len(deleted)}}
    for k, ps in (("changed", changed), ("created", created), ("deleted", deleted)):
        out[k] = [p for p in ps if not is_expected(p)][:50]
    out["violations"] = sum(1 for ps in (changed, created, deleted) for p in ps if not any(fnmatch.fnmatch(p, g) for g in expected))
    out["expected_unchanged"] = sorted(g for g, h in hit.items() if not h)[:50]
    return out


def audit_evaluate(env, task, req, score, err, t_first) -> dict:
    ev = task.get("evaluator") or {}
    flags = []
    a = {"version": AUDIT_VERSION, "checker": {"seconds": round(t_first, 3), "error_class": error_class(err)},
         "recheck": {"ran": False}, "redundant": {"ran": False}, "scope": {"ran": False}}
    if err is not None:
        flags.append("checker_timeout" if isinstance(err, CheckerTimeout) else "checker_crash")
    lab = is_lab_task(task)
    ctx = Ctx(req["host"], req["server_port"], task, ev.get("options") or {}, env.cache_dir,
              state_url=req.get("state_url")) if lab or ev.get("scope") else None
    # recheck: the same checker again on the same state
    if err is None and (ev.get("audit_recheck", True) is not False):
        if lab or not ev.get("postconfig"):
            t0 = time.monotonic()
            try:
                if lab:
                    fn = lab_function(req, ev.get("verifier"), ev.get("function"), ev.get("verifier_sha256"), task)
                    s2, _ = checked_call(fn, ev, ctx, ev.get("options") or {})
                else:
                    s2 = float(with_deadline(checker_deadline(ev), env._evaluate))
                a["recheck"] = {"ran": True, "score": s2, "agree": s2 == score, "seconds": round(time.monotonic() - t0, 3)}
                if s2 != score:
                    flags.append("nondeterministic")
            except Exception as e:  # noqa: BLE001
                a["recheck"] = {"ran": True, "score": None, "agree": False, "error": f"{type(e).__name__}: {e}"[:300],
                                "error_class": error_class(e), "seconds": round(time.monotonic() - t0, 3)}
                flags.append("nondeterministic")
        else:
            a["recheck"] = {"ran": False, "skipped": "postconfig (a second run could change the state)"}
    # redundant: an independent checker the task declares
    red = ev.get("redundant")
    if err is None and isinstance(red, dict) and lab:
        t0 = time.monotonic()
        try:
            # the redundant checker names its own file or hash, else the primary's
            rsha = red.get("verifier_sha256") or (None if red.get("verifier") else ev.get("verifier_sha256"))
            fn = lab_function(req, red.get("verifier") or ev.get("verifier"), red.get("function"), rsha, task)
            opts = red.get("options") if red.get("options") is not None else (ev.get("options") or {})
            rctx = Ctx(req["host"], req["server_port"], task, opts, env.cache_dir)
            s3, info3 = call_checker(fn, ev, rctx, opts)
            a["redundant"] = {"ran": True, "checker": f"{red.get('verifier') or ev.get('verifier') or rsha[:12]}.{red.get('function')}",
                              "verifier_sha256": fn.sha256, "score": s3, "agree": s3 == score,
                              "seconds": round(time.monotonic() - t0, 3)}
            if s3 != score:
                flags.append("redundant_disagree")
        except Exception as e:  # noqa: BLE001
            a["redundant"] = {"ran": True, "score": None, "agree": False, "error": f"{type(e).__name__}: {e}"[:300],
                              "error_class": error_class(e), "seconds": round(time.monotonic() - t0, 3)}
            flags.append("redundant_disagree")
    elif red is not None and not lab:
        a["redundant"] = {"ran": False, "skipped": "redundant checkers are lab verifiers"}
    # scope: state edits outside what the task asked for
    if isinstance(ev.get("scope"), dict):
        t0 = time.monotonic()
        try:
            a["scope"] = scope_check(ctx, ev["scope"], req, task)
            a["scope"]["seconds"] = round(time.monotonic() - t0, 3)
            if a["scope"]["violations"]:
                flags.append("scope_violation")
        except Exception as e:  # noqa: BLE001
            a["scope"] = {"ran": True, "error": f"{type(e).__name__}: {e}"[:300], "seconds": round(time.monotonic() - t0, 3)}
            flags.append("scope_unchecked")
    a["flags"] = flags
    return a


def main(argv) -> dict:
    verb = argv[1] if len(argv) > 1 else ""
    if verb not in ("setup", "evaluate", "stage"):
        return {"ok": False, "error": f"usage: drums_osw.py setup|evaluate|stage|serve < request.json (got {verb!r})"}
    req = json.load(sys.stdin)
    if verb != "stage" and not os.environ.get("DRUMS_OSW_NO_SERVER"):
        out = via_server(verb, req)
        if out is not None:
            return out
    return run_request(verb, req)


def run_request(verb, req) -> dict:
    task = req["task"]
    t0 = time.monotonic()
    staged = stage(task, req["cache_dir"])
    if verb == "stage":
        return {"ok": True, "staged": staged, "seconds": round(time.monotonic() - t0, 3)}
    env = OswEnv(req["osworld_dir"], req["host"], req["server_port"], req.get("chromium_port"), req.get("vlc_port"),
                 req["cache_dir"], req.get("client_password", "password"))
    env.load(task)
    env.cache_dir = private_cache(req["cache_dir"], task["id"], staged)
    env.setup_controller.reset_cache_dir(env.cache_dir)
    route_root_steps(env.setup_controller, req.get("provision_url"))
    restrict_uploads(env.setup_controller, req.get("assets_dir") or DEFAULT_ASSETS_DIR)
    try:
        return run_verb(verb, env, task, staged, t0, req)
    finally:
        shutil.rmtree(env.cache_dir, ignore_errors=True)


def run_verb(verb, env, task, staged, t0, req=None) -> dict:
    if verb == "setup":
        ok = env.setup_controller.setup(env.config, False)
        r = {"ok": bool(ok), "seconds": round(time.monotonic() - t0, 3), "n_steps": len(env.config), "staged": len(staged)}
        if not ok:
            r["error"] = "OSWorld setup returned False (a config step failed; see the helper log)"
        elif req is not None and is_expect_only((task.get("evaluator") or {}).get("scope")):
            # the start state the episode's evaluate compares with; a failure here shows as scope_unchecked there
            try:
                r["scope_baseline"] = record_scope_baseline(Ctx(req["host"], req["server_port"], task, {}, env.cache_dir), task, req)
            except Exception as e:  # noqa: BLE001
                r["scope_baseline"] = {"ran": True, "error": f"{type(e).__name__}: {e}"[:300]}
        return r
    info = None
    t1 = time.monotonic()
    exc = None
    try:
        if is_lab_task(task):
            score, info = run_lab_verifier(env, task, req)
        else:
            score = with_deadline(checker_deadline(task.get("evaluator")), env._evaluate)
        err = None
    except Exception as e:  # a checker error is its own outcome, never a score
        score, err, exc = None, f"{type(e).__name__}: {e}"[:800], e
    t_first = time.monotonic() - t1
    score = None if score is None else float(score)
    ev = task.get("evaluator") or {}
    try:
        audit = audit_evaluate(env, task, req, score, exc, t_first)
    except Exception as e:  # noqa: BLE001 - the audit never turns a score into an error
        audit = {"version": AUDIT_VERSION, "error": f"{type(e).__name__}: {e}"[:300], "flags": ["audit_error"]}
    try:
        audit.update(reads_of(env, req))
    except Exception as e:  # noqa: BLE001
        audit["reads"] = "in_band"
        audit["reads_error"] = f"{type(e).__name__}: {e}"[:200]
    out = {"ok": True, "score": score, "checker_error": err,
           "seconds": round(time.monotonic() - t0, 3), "osworld_commit": OSWORLD_COMMIT,
           "postconfig_ran": bool(ev.get("postconfig")), "audit": audit}
    if is_lab_task(task):
        fn = getattr(env, "lab_fn", None)
        out["verifier"] = f"{ev.get('verifier') or (ev.get('verifier_sha256') or '')[:12]}.{ev.get('function') or 'reward'}"
        out["verifier_sha256"] = getattr(fn, "sha256", None) or ev.get("verifier_sha256")
        if getattr(fn, "remote", False):
            out["sandbox"] = fn.report()
        out["info"] = info
    return out


# ------------------------------------------------------------------------------------------------ fork server
# Importing OSWorld's controllers, getters and metrics costs about 4 s and 12 CPU-seconds per helper process; at 128+
# envs the checkers' imports alone needed more cores than the host has. `serve` imports once and forks a worker per
# request (copy-on-write; nothing is shared between requests but the read-only imported code). The client side is
# this same script run by drumsd as before: it hands its request to the server if the socket answers, else does the
# work itself. A worker dies with its client: if the client goes away (drumsd's timeout kills it), the worker's
# process group is killed.
SOCK = "/run/drums-osw/osw.sock"


def via_server(verb, req, sock_path=SOCK):
    import socket
    try:
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c.connect(sock_path)
    except OSError:
        return None
    with c:
        c.sendall(json.dumps({"verb": verb, "req": req}).encode() + b"\n")
        buf = b""
        while True:
            b = c.recv(1 << 16)
            if not b:
                break
            buf += b
    line = buf.decode(errors="replace").strip().splitlines()
    if not line:
        return {"ok": False, "error": "osw server closed the connection without a reply"}
    return json.loads(line[-1])


def _worker(verb, req, wfd, efd):
    os.setpgid(0, 0)
    os.dup2(efd, 2)
    sys.stdout = sys.stderr = os.fdopen(2, "w", buffering=1)
    logging.basicConfig(stream=sys.stderr, level=logging.INFO, force=True)
    try:
        out = run_request(verb, req)
    except Exception as e:  # noqa: BLE001
        out = {"ok": False, "error": f"{type(e).__name__}: {e}"[:1200], "trace": traceback.format_exc()[-2000:]}
    os.write(wfd, (json.dumps(out, default=str) + "\n").encode())
    os._exit(0)


def _handle(conn):
    import select
    import signal
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    f = conn.makefile("rb")
    msg = json.loads(f.readline())
    r, w = os.pipe()
    err = tempfile.TemporaryFile()
    pid = os.fork()
    if pid == 0:
        os.close(r)
        conn.close()
        _worker(msg["verb"], msg["req"], w, err.fileno())
    os.close(w)
    reply = b""
    while True:
        rd, _, _ = select.select([r, conn], [], [])
        if conn in rd and not conn.recv(1, __import__("socket").MSG_PEEK):
            os.killpg(pid, signal.SIGKILL)      # the client went away: so does the work
            os.waitpid(pid, 0)
            return
        if r in rd:
            b = os.read(r, 1 << 16)
            if not b:
                break
            reply += b
    os.waitpid(pid, 0)
    try:
        os.killpg(pid, signal.SIGKILL)          # anything the worker left running
    except OSError:
        pass
    if not reply.strip():
        err.seek(0)
        tail = err.read()[-1200:].decode(errors="replace")
        reply = (json.dumps({"ok": False, "error": f"osw worker exited without a reply; stderr: {tail}"}) + "\n").encode()
    conn.sendall(reply)


def serve(argv):
    import signal
    import socket
    sock_path = argv[argv.index("--sock") + 1] if "--sock" in argv else SOCK
    osworld_dir = argv[argv.index("--osworld-dir") + 1]
    os.chdir(osworld_dir)
    sys.path.insert(0, osworld_dir)
    import desktop_env.controllers.python  # noqa: F401
    import desktop_env.controllers.setup  # noqa: F401
    import desktop_env.desktop_env  # noqa: F401
    import desktop_env.evaluators.getters  # noqa: F401
    import desktop_env.evaluators.metrics  # noqa: F401
    signal.signal(signal.SIGCHLD, signal.SIG_IGN)      # connection handlers are reaped by the kernel
    try:
        os.unlink(sock_path)
    except FileNotFoundError:
        pass
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock_path)
    os.chmod(sock_path, 0o600)
    srv.listen(1024)
    print(f"drums_osw serve: OSWorld imported, listening on {sock_path}", file=sys.stderr, flush=True)
    while True:
        conn, _ = srv.accept()
        if os.fork() == 0:
            srv.close()
            try:
                _handle(conn)
            finally:
                os._exit(0)
        conn.close()


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "serve":
        logging.basicConfig(stream=sys.stderr, level=logging.WARNING)
        serve(sys.argv)
        sys.exit(1)
    # OSWorld logs and prints; keep stdout for the one reply line
    real_stdout = sys.stdout
    sys.stdout = sys.stderr
    logging.basicConfig(stream=sys.stderr, level=logging.INFO)
    for n in ("urllib3", "httpx", "PIL"):
        logging.getLogger(n).setLevel(logging.WARNING)
    try:
        out = main(sys.argv)
    except Exception as e:  # noqa: BLE001
        out = {"ok": False, "error": f"{type(e).__name__}: {e}"[:1200], "trace": traceback.format_exc()[-2000:]}
    real_stdout.write(json.dumps(out, default=str) + "\n")
    real_stdout.flush()
