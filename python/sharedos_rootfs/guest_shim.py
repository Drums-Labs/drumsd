# drums-guest-shim
"""The Drums guest service for a bring-your-own image (profile `oci`): the subset of the OSWorld guest server's HTTP API
that drumsd and the SDKs use, served from inside the slot by the IMAGE's own python3 with the standard library only.

    python3 -c <this file> --port 5000 [--display :99] [--cwd DIR] [--token-env NAME]

--cwd: where commands run (the desktop user's home for the guest port; the image's WorkingDir for a root channel, as
`docker exec`). --token-env: every route but /platform and /healthz needs `Authorization: Bearer <token>`, the token
taken from that environment variable, which is then removed from the environment commands get.

    python3 -c <this file> --control-proxy LISTEN --upstream PORT --digest-file PATH --upstream-token-env NAME

--control-proxy: instead, a control-token proxy in front of an image's own service on 127.0.0.1:PORT whose
framework-only routes take a control token fixed when the template was made (an AgentEnv driver reads its token's
digest from the environment once, at start, so a restored desktop keeps the template's). A request whose bearer token
hashes to the sha256 in PATH (written into the restored desktop for each deploy, by root) is sent on with the
template's token (from NAME, which is removed from the environment) in its place; any other request is sent on
unchanged, so the service keeps its own semantics (its card and MCP answer anyone, its framework routes refuse). With
no PATH yet, no request carries the template's token. One request per connection (Connection: close), and an Upgrade
(WebSocket) is piped both ways once its request head is sent. Run as root: PATH's directory is made 0700.

Like the supervisor, its source is passed on the command line: no file is added to the image. Python 3.8+.

Routes (OSWorld's shapes, desktop_env/server/main.py at the pinned commit):
  GET  /platform                      "Linux"
  GET  /screenshot                    PNG of the X root window (libX11 XGetImage through ctypes; no tool needed)
  POST /execute, /setup/execute       {command, shell} -> {status, output, error, returncode}; 120 s limit
  POST /setup/launch                  {command, shell} started detached
  POST /file                          form file_path -> the file's bytes (404 when missing)
  POST /setup/upload                  multipart file_path + file -> written
  POST /screen_size                   {width, height}
  GET  /cursor_position               [x, y]
Not served (404): /accessibility, /terminal, recording, wallpaper and the window routes. OSWorld task setups that
need them do not run on this profile; drumsd's own step, screenshot and exec do.

pyautogui: drumsd's `pyautogui` action runs `python3 -c "import pyautogui; ..."`. When the image's python3 has no
pyautogui, the shim puts a small compatible module (click, moveTo, dragTo, scroll, write/typewrite, press, hotkey,
keyDown/keyUp, mouseDown/mouseUp, position, size) on PYTHONPATH for the commands it runs, under the user's
/run/user/<uid> (the slot's upper layer, never the image). It drives X through xdotool, which must be in the image for
those actions; screenshots and exec do not need it.
"""

import ctypes
import ctypes.util
import json
import os
import shlex
import signal
import struct
import subprocess
import sys
import threading
import zlib
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import parse_qs

EXEC_TIMEOUT_S = 120

PYAUTOGUI_COMPAT = r'''
"""Drums' pyautogui stand-in for images without pyautogui (xdotool underneath). Not the real library."""
import subprocess, time, shutil
FAILSAFE = False
PAUSE = 0.0
_XDO = shutil.which("xdotool")
def _x(*a):
    if not _XDO:
        raise RuntimeError("this image has no xdotool, which Drums' pyautogui stand-in needs")
    return subprocess.run([_XDO] + [str(x) for x in a], check=True, capture_output=True, text=True).stdout
_BTN = {"left": 1, "middle": 2, "right": 3, 1: 1, 2: 2, 3: 3}
_KEYS = {"enter": "Return", "return": "Return", "esc": "Escape", "escape": "Escape", "tab": "Tab", "space": "space",
         "backspace": "BackSpace", "delete": "Delete", "del": "Delete", "up": "Up", "down": "Down", "left": "Left",
         "right": "Right", "home": "Home", "end": "End", "pageup": "Prior", "pagedown": "Next", "pgup": "Prior",
         "pgdn": "Next", "ctrl": "ctrl", "ctrlleft": "Control_L", "ctrlright": "Control_R", "control": "ctrl",
         "alt": "alt", "altleft": "Alt_L", "altright": "Alt_R", "shift": "shift", "shiftleft": "Shift_L",
         "shiftright": "Shift_R", "win": "super", "winleft": "Super_L", "winright": "Super_R", "command": "super",
         "super": "super", "insert": "Insert", "capslock": "Caps_Lock", "printscreen": "Print", "menu": "Menu"}
for _i in range(1, 25):
    _KEYS["f%d" % _i] = "F%d" % _i
def isShiftCharacter(c):
    return c.isupper() or c in '~!@#$%^&*()_+{}|:"<>?'
def _key(k):
    k = str(k)
    return _KEYS.get(k.lower(), k)
def size():
    w, h = _x("getdisplaygeometry").split()
    return int(w), int(h)
def position():
    out = dict(kv.split(":") for kv in _x("getmouselocation").split() if ":" in kv)
    return int(out["x"]), int(out["y"])
def _xy(x, y):
    if x is None and y is None:
        return position()
    if isinstance(x, (tuple, list)):
        return int(x[0]), int(x[1])
    px, py = position()
    return int(px if x is None else x), int(py if y is None else y)
def moveTo(x=None, y=None, duration=0.0, *a, **k):
    x, y = _xy(x, y)
    _x("mousemove", "--sync", x, y)
def moveRel(dx=0, dy=0, *a, **k):
    _x("mousemove_relative", "--sync", "--", int(dx), int(dy))
move = moveRel
def click(x=None, y=None, clicks=1, interval=0.0, button="left", *a, **k):
    if x is not None or y is not None:
        moveTo(x, y)
    _x("click", "--repeat", int(clicks), "--delay", int(interval * 1000), _BTN[button])
def doubleClick(x=None, y=None, interval=0.0, button="left", *a, **k):
    click(x, y, 2, interval, button)
def tripleClick(x=None, y=None, interval=0.0, button="left", *a, **k):
    click(x, y, 3, interval, button)
def rightClick(x=None, y=None, *a, **k):
    click(x, y, 1, 0.0, "right")
def middleClick(x=None, y=None, *a, **k):
    click(x, y, 1, 0.0, "middle")
def mouseDown(x=None, y=None, button="left", *a, **k):
    if x is not None or y is not None:
        moveTo(x, y)
    _x("mousedown", _BTN[button])
def mouseUp(x=None, y=None, button="left", *a, **k):
    if x is not None or y is not None:
        moveTo(x, y)
    _x("mouseup", _BTN[button])
def dragTo(x=None, y=None, duration=0.0, button="left", *a, **k):
    mouseDown(button=button)
    time.sleep(max(duration, 0.05))
    moveTo(x, y)
    mouseUp(button=button)
def dragRel(dx=0, dy=0, duration=0.0, button="left", *a, **k):
    px, py = position()
    dragTo(px + dx, py + dy, duration, button)
def scroll(clicks, x=None, y=None, *a, **k):
    if x is not None or y is not None:
        moveTo(x, y)
    n = int(clicks)
    if n:
        _x("click", "--repeat", abs(n), 4 if n > 0 else 5)
vscroll = scroll
def hscroll(clicks, x=None, y=None, *a, **k):
    if x is not None or y is not None:
        moveTo(x, y)
    n = int(clicks)
    if n:
        _x("click", "--repeat", abs(n), 7 if n > 0 else 6)
def write(message, interval=0.0, *a, **k):
    if isinstance(message, (list, tuple)):
        for m in message:
            press(m)
            time.sleep(interval)
        return
    _x("type", "--delay", max(int(interval * 1000), 12), "--", message)
typewrite = write
def press(keys, presses=1, interval=0.0, *a, **k):
    for _ in range(int(presses)):
        for key in (keys if isinstance(keys, (list, tuple)) else [keys]):
            _x("key", "--", _key(key))
            time.sleep(interval)
def keyDown(key, *a, **k):
    _x("keydown", "--", _key(key))
def keyUp(key, *a, **k):
    _x("keyup", "--", _key(key))
def hotkey(*keys, **k):
    _x("key", "--", "+".join(_key(x) for x in keys))
def sleep(s):
    time.sleep(s)
'''


# ------------------------------------------------------------------------------------------------------------- X11

class XImage(ctypes.Structure):
    _fields_ = [("width", ctypes.c_int), ("height", ctypes.c_int), ("xoffset", ctypes.c_int), ("format", ctypes.c_int),
                ("data", ctypes.POINTER(ctypes.c_char)), ("byte_order", ctypes.c_int), ("bitmap_unit", ctypes.c_int),
                ("bitmap_bit_order", ctypes.c_int), ("bitmap_pad", ctypes.c_int), ("depth", ctypes.c_int),
                ("bytes_per_line", ctypes.c_int), ("bits_per_pixel", ctypes.c_int), ("red_mask", ctypes.c_ulong),
                ("green_mask", ctypes.c_ulong), ("blue_mask", ctypes.c_ulong)]


class X11:
    """One display connection, used under a lock (Xlib is not thread-safe without XInitThreads)."""
    ZPIXMAP = 2
    ALL_PLANES = ctypes.c_ulong(0xFFFFFFFF)

    def __init__(self, display):
        name = ctypes.util.find_library("X11") or "libX11.so.6"
        self.lib = ctypes.CDLL(name)
        L = self.lib
        L.XOpenDisplay.restype = ctypes.c_void_p
        L.XOpenDisplay.argtypes = [ctypes.c_char_p]
        L.XDefaultRootWindow.restype = ctypes.c_ulong
        L.XDefaultRootWindow.argtypes = [ctypes.c_void_p]
        L.XDefaultScreen.argtypes = [ctypes.c_void_p]
        L.XDisplayWidth.argtypes = [ctypes.c_void_p, ctypes.c_int]
        L.XDisplayHeight.argtypes = [ctypes.c_void_p, ctypes.c_int]
        L.XGetImage.restype = ctypes.POINTER(XImage)
        L.XGetImage.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int, ctypes.c_int, ctypes.c_uint, ctypes.c_uint,
                                ctypes.c_ulong, ctypes.c_int]
        L.XDestroyImage.argtypes = [ctypes.POINTER(XImage)]
        L.XQueryPointer.argtypes = [ctypes.c_void_p, ctypes.c_ulong] + [ctypes.c_void_p] * 2 + [ctypes.c_void_p] * 4 + [ctypes.c_void_p]
        self.display_name = display
        self.lock = threading.Lock()
        self.dpy = None

    def _open(self):
        if self.dpy is None:
            self.dpy = self.lib.XOpenDisplay(self.display_name.encode())
            if not self.dpy:
                raise RuntimeError("cannot open X display %s" % self.display_name)
        return self.dpy

    def size(self):
        with self.lock:
            d = self._open()
            s = self.lib.XDefaultScreen(d)
            return self.lib.XDisplayWidth(d, s), self.lib.XDisplayHeight(d, s)

    def cursor(self):
        with self.lock:
            d = self._open()
            root = self.lib.XDefaultRootWindow(d)
            w1, w2 = ctypes.c_ulong(), ctypes.c_ulong()
            rx, ry, wx, wy = ctypes.c_int(), ctypes.c_int(), ctypes.c_int(), ctypes.c_int()
            m = ctypes.c_uint()
            self.lib.XQueryPointer(d, root, ctypes.byref(w1), ctypes.byref(w2), ctypes.byref(rx), ctypes.byref(ry),
                                   ctypes.byref(wx), ctypes.byref(wy), ctypes.byref(m))
            return rx.value, ry.value

    def screenshot_png(self):
        with self.lock:
            d = self._open()
            s = self.lib.XDefaultScreen(d)
            w, h = self.lib.XDisplayWidth(d, s), self.lib.XDisplayHeight(d, s)
            img = self.lib.XGetImage(d, self.lib.XDefaultRootWindow(d), 0, 0, w, h, self.ALL_PLANES, self.ZPIXMAP)
            if not img:
                self.dpy = None
                raise RuntimeError("XGetImage failed")
            try:
                im = img.contents
                if im.bits_per_pixel != 32:
                    raise RuntimeError("unsupported X image depth: %d bits per pixel" % im.bits_per_pixel)
                bpl = im.bytes_per_line
                raw = ctypes.string_at(im.data, bpl * h)
                little = im.byte_order == 0
                red_shift = (im.red_mask & -im.red_mask).bit_length() - 1
            finally:
                self.lib.XDestroyImage(img)
        return encode_png(raw, w, h, bpl, little, red_shift)


def encode_png(raw, w, h, bpl, little=True, red_shift=16):
    """RGB PNG from 32-bit X pixels (the usual TrueColor layout: red at bit 16, green 8, blue 0)."""
    if bpl != w * 4:
        raw = b"".join(raw[y * bpl:y * bpl + w * 4] for y in range(h))
    # byte index of each channel inside one little- or big-endian 32-bit pixel
    def idx(shift):
        b = shift // 8
        return b if little else 3 - b
    ri, gi, bi = idx(red_shift), idx(8), idx(0 if red_shift == 16 else 16)
    n = w * h
    rgb = bytearray(n * 3)
    rgb[0::3] = raw[ri::4]
    rgb[1::3] = raw[gi::4]
    rgb[2::3] = raw[bi::4]
    stride = w * 3
    rows = bytearray((stride + 1) * h)
    for y in range(h):
        o = y * (stride + 1)
        rows[o + 1:o + 1 + stride] = rgb[y * stride:(y + 1) * stride]

    def chunk(tag, data):
        c = struct.pack(">I", len(data)) + tag + data
        return c + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(bytes(rows), 1)) + chunk(b"IEND", b""))


# ------------------------------------------------------------------------------------------------------------ server

class State:
    x11 = None
    env = None
    cwd = "/"
    token = None


def child_env():
    return dict(State.env)


def run_command(data):
    shell = bool(data.get("shell", False))
    command = data.get("command", "" if shell else [])
    if isinstance(command, str) and not shell:
        command = shlex.split(command)
    if not shell:
        command = [os.path.expanduser(a) if isinstance(a, str) and a.startswith("~/") else a for a in command]
    r = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, shell=shell,
                       env=child_env(), cwd=State.cwd, timeout=EXEC_TIMEOUT_S)
    return {"status": "success", "output": r.stdout.decode("utf-8", "replace"), "error": r.stderr.decode("utf-8", "replace"),
            "returncode": r.returncode}


def parse_multipart(body, ctype):
    boundary = None
    for part in ctype.split(";"):
        part = part.strip()
        if part.startswith("boundary="):
            boundary = part[len("boundary="):].strip('"')
    if not boundary:
        raise ValueError("multipart without boundary")
    fields = {}
    for seg in body.split(b"--" + boundary.encode())[1:]:
        if seg.startswith(b"--"):
            break                                   # the closing delimiter
        if seg.startswith(b"\r\n"):
            seg = seg[2:]
        if seg.endswith(b"\r\n"):
            seg = seg[:-2]                          # exactly the delimiter's CRLF: the content's own bytes are kept
        head, _, content = seg.partition(b"\r\n\r\n")
        name = None
        for line in head.decode("utf-8", "replace").split("\r\n"):
            if line.lower().startswith("content-disposition"):
                for kv in line.split(";"):
                    kv = kv.strip()
                    if kv.startswith("name="):
                        name = kv[5:].strip('"')
        if name:
            fields[name] = content
    return fields


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        sys.stderr.write("%s %s\n" % (self.address_string(), fmt % args))

    def _send(self, code, body, ctype="application/json"):
        if not isinstance(body, (bytes, bytearray)):
            body = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def _json(self):
        b = self._body()
        return json.loads(b) if b else {}

    def _authorized(self):
        if State.token is None or self.path in ("/platform", "/healthz"):
            return True
        import hmac
        got = self.headers.get("Authorization") or ""
        if hmac.compare_digest(got.encode(), ("Bearer " + State.token).encode()):
            return True
        self._body()
        self._send(401, {"status": "error", "message": "this channel takes the template's bearer token"})
        return False

    def do_GET(self):
        if not self._authorized():
            return
        try:
            if self.path == "/platform":
                return self._send(200, b"Linux", "text/plain")
            if self.path.startswith("/screenshot"):
                return self._send(200, State.x11.screenshot_png(), "image/png")
            if self.path == "/cursor_position":
                return self._send(200, list(State.x11.cursor()))
            if self.path == "/healthz":
                return self._send(200, {"ok": True, "shim": "drums-guest-shim"})
            return self._send(404, {"status": "error", "message": "not served by the Drums guest shim: %s" % self.path})
        except Exception as e:      # noqa: BLE001
            return self._send(500, {"status": "error", "message": "%s: %s" % (type(e).__name__, e)})

    def do_POST(self):
        if not self._authorized():
            return
        try:
            if self.path in ("/execute", "/setup/execute"):
                try:
                    return self._send(200, run_command(self._json()))
                except subprocess.TimeoutExpired:
                    return self._send(500, {"status": "error", "message": "command timed out after %d s" % EXEC_TIMEOUT_S})
            if self.path == "/setup/launch":
                d = self._json()
                shell = bool(d.get("shell", False))
                cmd = d.get("command", "" if shell else [])
                if isinstance(cmd, str) and not shell:
                    cmd = shlex.split(cmd)
                subprocess.Popen(cmd, shell=shell, env=child_env(), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, start_new_session=True, cwd=State.cwd)
                return self._send(200, {"status": "success", "message": "launched"})
            if self.path == "/file":
                b = self._body()
                ctype = self.headers.get("Content-Type") or ""
                path = (parse_multipart(b, ctype).get("file_path", b"").decode() if ctype.startswith("multipart/")
                        else (parse_qs(b.decode()).get("file_path") or [""])[0])
                if not path or not os.path.isfile(path):
                    return self._send(404, {"status": "error", "message": "file not found"})
                with open(path, "rb") as f:
                    return self._send(200, f.read(), "application/octet-stream")
            if self.path == "/setup/upload":
                fields = parse_multipart(self._body(), self.headers.get("Content-Type") or "")
                path = fields.get("file_path", b"").decode()
                if not path or "file" not in fields:
                    return self._send(400, {"status": "error", "message": "file_path and file are required"})
                os.makedirs(os.path.dirname(path) or "/", exist_ok=True)
                with open(path, "wb") as f:
                    f.write(fields["file"])
                return self._send(200, {"status": "success"})
            if self.path == "/screen_size":
                w, h = State.x11.size()
                return self._send(200, {"width": w, "height": h})
            return self._send(404, {"status": "error", "message": "not served by the Drums guest shim: %s" % self.path})
        except Exception as e:      # noqa: BLE001
            return self._send(500, {"status": "error", "message": "%s: %s" % (type(e).__name__, e)})


class Server(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def has_pyautogui():
    try:
        import importlib.util
        return importlib.util.find_spec("pyautogui") is not None
    except Exception:      # noqa: BLE001
        return False


def swap_authorization(head, digest, swap):
    """The request head to send upstream: its Authorization replaced by `swap` when its bearer token's sha256 is
    `digest` (a non-empty lowercase hex string), hop-by-hop Connection headers dropped and `Connection: close` added
    unless it is an Upgrade. Returns (head, content_length or None, chunked, upgrade)."""
    import hashlib
    import hmac
    lines = head.split(b"\r\n")
    out, length, chunked, upgrade = [lines[0]], None, False, False
    for line in lines[1:]:
        if not line:
            continue
        k, _, v = line.partition(b":")
        key, val = k.strip().lower(), v.strip()
        if key == b"authorization":
            scheme, _, tok = val.partition(b" ")
            if digest and scheme == b"Bearer" and tok and hmac.compare_digest(hashlib.sha256(tok.strip()).hexdigest(), digest):
                line = b"Authorization: " + swap
        elif key == b"connection":
            if b"upgrade" not in val.lower():
                continue
            upgrade = True
        elif key in (b"keep-alive", b"proxy-connection"):
            continue
        elif key == b"content-length":
            length = int(val)
        elif key == b"transfer-encoding" and b"chunked" in val.lower():
            chunked = True
        out.append(line)
    if not upgrade:
        out.append(b"Connection: close")
    return b"\r\n".join(out) + b"\r\n\r\n", length, chunked, upgrade


def control_proxy(listen, upstream, digest_file, token):
    import asyncio
    d = os.path.dirname(digest_file)
    os.makedirs(d, mode=0o700, exist_ok=True)
    os.chmod(d, 0o700)
    swap = b"Bearer " + token.encode()

    def digest():
        try:
            with open(digest_file) as f:
                v = f.read().strip().lower()
            return v if len(v) == 64 and all(c in "0123456789abcdef" for c in v) else ""
        except OSError:
            return ""

    async def pipe(r, w):
        try:
            while True:
                b = await r.read(65536)
                if not b:
                    break
                w.write(b)
                await w.drain()
        except (ConnectionError, OSError):
            pass
        finally:
            try:
                w.close()
            except Exception:      # noqa: BLE001
                pass

    async def handle(cr, cw):
        uw = None
        try:
            head = await cr.readuntil(b"\r\n\r\n")
            out, length, chunked, upgrade = swap_authorization(head[:-4], digest(), swap)
            ur, uw = await asyncio.open_connection("127.0.0.1", upstream)
            uw.write(out)
            if upgrade:
                await asyncio.gather(pipe(cr, uw), pipe(ur, cw))
                return
            if length:
                uw.write(await cr.readexactly(length))
            elif chunked:
                while True:
                    line = await cr.readline()
                    uw.write(line)
                    if int(line.split(b";")[0].strip() or b"0", 16) == 0:
                        while True:
                            t = await cr.readline()
                            uw.write(t)
                            if t in (b"\r\n", b"\n", b""):
                                break
                        break
                    uw.write(await cr.readexactly(int(line.split(b";")[0].strip(), 16) + 2))
            await uw.drain()
            await pipe(ur, cw)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError, OSError, ValueError):
            pass
        finally:
            for w in (cw, uw):
                if w is not None:
                    try:
                        w.close()
                    except Exception:      # noqa: BLE001
                        pass

    async def serve():
        srv = await asyncio.start_server(handle, "0.0.0.0", listen, limit=1 << 16)
        sys.stderr.write("drums-guest-shim control proxy on :%d -> 127.0.0.1:%d\n" % (listen, upstream))
        sys.stderr.flush()
        async with srv:
            await srv.serve_forever()

    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    asyncio.run(serve())


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--control-proxy" in argv:
        name = argv[argv.index("--upstream-token-env") + 1]
        token = os.environ.pop(name, "")
        if not token:
            sys.stderr.write("drums-guest-shim: --upstream-token-env %s is empty: refusing to serve\n" % name)
            sys.exit(2)
        return control_proxy(int(argv[argv.index("--control-proxy") + 1]), int(argv[argv.index("--upstream") + 1]),
                             argv[argv.index("--digest-file") + 1], token)
    port = int(argv[argv.index("--port") + 1]) if "--port" in argv else 5000
    display = argv[argv.index("--display") + 1] if "--display" in argv else os.environ.get("DISPLAY", ":0")
    State.env = dict(os.environ, DISPLAY=display)
    State.cwd = argv[argv.index("--cwd") + 1] if "--cwd" in argv else (State.env.get("HOME") or "/")
    if "--token-env" in argv:
        name = argv[argv.index("--token-env") + 1]
        State.token = State.env.pop(name, None) or None
        os.environ.pop(name, None)
        if not State.token:
            sys.stderr.write("drums-guest-shim: --token-env %s given but the variable is empty: refusing to serve\n" % name)
            sys.exit(2)
    State.x11 = X11(display)
    if not has_pyautogui():
        # the user's runtime dir when it has one (the slot makes /run/user/<uid>), else a private dir in /tmp
        base = "/run/user/%d" % os.getuid()
        d = os.path.join(base if os.access(base, os.W_OK) else "/tmp/.drums-guest-%d" % os.getuid(), "drums-guest", "py")
        os.makedirs(d, mode=0o700, exist_ok=True)
        with open(os.path.join(d, "pyautogui.py"), "w") as f:
            f.write(PYAUTOGUI_COMPAT)
        State.env["PYTHONPATH"] = d + ((":" + State.env["PYTHONPATH"]) if State.env.get("PYTHONPATH") else "")
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    srv = Server(("0.0.0.0", port), Handler)
    sys.stderr.write("drums-guest-shim on :%d display %s pyautogui=%s\n" % (port, display, "image" if has_pyautogui() else "compat"))
    sys.stderr.flush()
    srv.serve_forever()


if __name__ == "__main__":
    main()
