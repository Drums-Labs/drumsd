"""drums_osw.py: a task's download/cloud_file URLs are fetched on the host, so only from public addresses.

Any API client can send a task, and the host fetches its URLs outside every env's firewall and copies the file into the
desktop. The address a connection goes to must be the address that was checked: a name resolved once for a check and
again for the connection can answer a public address the first time and the metadata service or loopback the second
(DNS rebinding). No network needed: the servers here are on loopback, and the tests choose which addresses count as
public.
"""
import http.server
import importlib.util
import os
import socket
import tempfile
import threading
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("drums_osw", os.path.join(HERE, "..", "drums_osw.py"))
osw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(osw)

REAL_GETADDRINFO = socket.getaddrinfo


class Server:
    """An HTTP server on loopback that records every request it is sent. `redirect` sends every GET there instead."""

    def __init__(self, redirect=None):
        hits = self.hits = []

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append(self.path)
                if redirect:
                    self.send_response(302)
                    self.send_header("Location", redirect)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                body = b"host-only secret"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        self.httpd = http.server.HTTPServer(("127.0.0.1", 0), H)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def task(url, kind="download"):
    if kind == "download":
        return {"id": "fetch-test", "config": [{"type": "download", "parameters": {"files": [{"url": url, "path": "/home/user/f"}]}}]}
    return {"id": "fetch-test", "evaluator": {"expected": {"type": "cloud_file", "path": url, "dest": "gold.txt"}}}


def answers(*seq):
    """A resolver for the name `rebind.test` that gives the addresses in `seq` in turn (the last one from then on)."""
    calls = []

    def gai(host, port, *a, **k):
        if host != "rebind.test":
            return REAL_GETADDRINFO(host, port, *a, **k)
        ip = seq[min(len(calls), len(seq) - 1)]
        calls.append(ip)
        fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
        sa = (ip, port, 0, 0) if fam == socket.AF_INET6 else (ip, port)
        return [(fam, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sa)]

    gai.calls = calls
    return gai


class Stage(unittest.TestCase):
    def setUp(self):
        self.cache = tempfile.mkdtemp()
        p = mock.patch.object(osw.time, "sleep", lambda s: None)       # stage() backs off between attempts
        p.start()
        self.addCleanup(p.stop)

    def stage(self, t):
        return osw.stage(t, self.cache)

    def assertRefused(self, t, server=None):
        with self.assertRaises(Exception) as cm:
            self.stage(t)
        if server is not None:
            self.assertEqual(server.hits, [], "the host made a request to an address it must not reach")
        self.assertEqual([f for f in os.listdir(os.path.join(self.cache, t["id"])) if not f.startswith(".")], [])
        return cm.exception

    def test_a_file_url_is_refused(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt") as f:
            f.write("a file on the host")
            f.flush()
            for kind in ("download", "cloud_file"):
                e = self.assertRefused(task("file://" + f.name, kind))
                self.assertIn("http", str(e))

    def test_loopback_is_refused_before_any_request(self):
        s = Server()
        try:
            for kind in ("download", "cloud_file"):
                e = self.assertRefused(task(f"http://127.0.0.1:{s.port}/secret", kind), s)
                self.assertIn("not a public address", str(e))
        finally:
            s.close()

    def test_a_name_that_rebinds_to_loopback_never_reaches_it(self):
        # the name is public when it is checked (::1 counts as public in this test; nothing listens there) and loopback
        # the next time it is resolved; the request must never land on the loopback server
        s = Server()
        gai = answers("::1", "127.0.0.1")
        try:
            with mock.patch.object(socket, "getaddrinfo", gai), \
                    mock.patch.object(osw, "address_allowed", lambda ip: ip == "::1", create=True):
                self.assertRefused(task(f"http://rebind.test:{s.port}/secret"), s)
            self.assertIn("127.0.0.1", gai.calls)       # it was resolved again, and the second answer was refused
        finally:
            s.close()

    def test_a_name_with_one_private_address_is_refused(self):
        s = Server()
        try:
            def gai(host, port, *a, **k):
                if host != "mixed.test":
                    return REAL_GETADDRINFO(host, port, *a, **k)
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", port)),
                        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]
            with mock.patch.object(socket, "getaddrinfo", gai):
                e = self.assertRefused(task(f"http://mixed.test:{s.port}/secret"), s)
            self.assertIn("127.0.0.1", str(e))
        finally:
            s.close()

    def test_a_redirect_to_loopback_or_a_file_is_refused(self):
        inner = Server()
        try:
            for target in (f"http://localhost:{inner.port}/secret", "file:///etc/passwd"):
                outer = Server(redirect=target)
                seen = []

                def first_only(ip):         # every connection is checked when it is made: the first hop only is public
                    seen.append(ip)
                    return len(seen) == 1

                try:
                    with mock.patch.object(osw, "address_allowed", first_only):
                        self.assertRefused(task(f"http://127.0.0.1:{outer.port}/start"))
                    self.assertEqual(outer.hits[:1], ["/start"])
                    self.assertEqual(inner.hits, [])
                finally:
                    outer.close()
        finally:
            inner.close()

    def test_a_public_address_is_fetched(self):
        s = Server()
        try:
            with mock.patch.object(osw, "address_allowed", lambda ip: True):
                out = self.stage(task(f"http://127.0.0.1:{s.port}/file.txt"))
            self.assertEqual(s.hits, ["/file.txt"])
            self.assertEqual(out[0]["bytes"], len(b"host-only secret"))
        finally:
            s.close()


class AddressAllowed(unittest.TestCase):
    def test_ranges(self):
        for ip in ("127.0.0.1", "10.0.0.5", "172.16.0.1", "192.168.1.1", "100.64.0.1", "169.254.169.254", "0.0.0.0",
                   "224.0.0.1", "255.255.255.255", "192.0.2.1", "::1", "::", "fe80::1", "fd00:ec2::254", "fc00::1",
                   "ff02::1", "::ffff:127.0.0.1", "::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe", "64:ff9b::7f00:1",
                   "2002:a9fe:a9fe::1", "2002:7f00:1::1", "fe80::1%eth0"):
            self.assertFalse(osw.address_allowed(ip), ip)
        for ip in ("8.8.8.8", "1.1.1.1", "93.184.216.34", "2606:4700:4700::1111", "::ffff:8.8.8.8", "64:ff9b::808:808"):
            self.assertTrue(osw.address_allowed(ip), ip)


if __name__ == "__main__":
    unittest.main()
