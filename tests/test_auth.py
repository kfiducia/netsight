"""Investigator request handling: who the user is, what a direct caller can't do, response headers, and
the API key never following a changed LLM URL. Runs the real Handler on 127.0.0.1. Stdlib only."""
import http.client
import importlib.util
import json
import os
import socket
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from unittest import mock

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
spec = importlib.util.spec_from_file_location("inv_server_auth", os.path.join(REPO_ROOT, "investigator", "server.py"))
server = importlib.util.module_from_spec(spec)
spec.loader.exec_module(server)


class ServerCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        server.SETTINGS_FILE = os.path.join(cls.tmp.name, "settings.json")
        server.LABELS_FILE = os.path.join(cls.tmp.name, "labels.json")
        server.STATIC_DIR = os.path.join(REPO_ROOT, "investigator")
        server.VENDOR_DIR = os.path.join(REPO_ROOT, "investigator", "vendor")
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.tmp.cleanup()

    def req(self, method, path, headers=(), body=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        c.putrequest(method, path)
        for k, v in headers:   # a list, so a header can be sent twice
            c.putheader(k, v)
        data = json.dumps(body).encode() if body is not None else b""
        if body is not None:
            c.putheader("Content-Type", "application/json")
            c.putheader("Content-Length", str(len(data)))
        c.endheaders(data or None)
        r = c.getresponse()
        out = r.status, dict(r.getheaders()), r.read()
        c.close()
        return out


class TestIdentity(ServerCase):
    def test_signed_in(self):
        status, _, body = self.req("GET", "/api", [("X-authentik-username", "alice")])
        self.assertEqual((status, json.loads(body)["user"]), (200, "alice"))

    def test_no_header_refused(self):
        self.assertEqual(self.req("GET", "/api")[0], 401)

    def test_duplicate_header_refused(self):
        """A proxy that appends its header after the client's would otherwise let the client's win."""
        status, _, _ = self.req("GET", "/api", [("X-authentik-username", "mallory"), ("X-authentik-username", "alice")])
        self.assertEqual(status, 400)

    def test_odd_user_names_refused(self):
        for name in ("_anonymous", "a b", "x\x7f", "../etc", "a" * 200):
            with self.subTest(name=name):
                self.assertEqual(self.req("GET", "/api", [("X-authentik-username", name)])[0], 400)

    def test_user_pattern_override(self):
        import re
        with mock.patch.object(server, "USER_RE", re.compile(r"[\w .@-]{1,200}")):
            self.assertEqual(self.req("GET", "/api", [("X-authentik-username", "Jane Doe")])[0], 200)

    def test_proxy_secret(self):
        with mock.patch.object(server, "AUTH_PROXY_SECRET", "s3cret"):
            self.assertEqual(self.req("GET", "/api", [("X-authentik-username", "alice")])[0], 401)
            self.assertEqual(self.req("GET", "/api", [("X-authentik-username", "alice"),
                                                      ("X-Netsight-Proxy-Secret", "wrong")])[0], 401)
            self.assertEqual(self.req("GET", "/api", [("X-authentik-username", "alice"),
                                                      ("X-Netsight-Proxy-Secret", "s3cret")])[0], 200)

    def test_healthz_needs_nothing(self):
        self.assertEqual(self.req("GET", "/healthz")[0], 200)


class TestRequests(ServerCase):
    def test_negative_content_length(self):
        s = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        s.sendall(b"POST /api/settings HTTP/1.1\r\nHost: x\r\nX-authentik-username: alice\r\n"
                  b"Content-Type: application/json\r\nContent-Length: -1\r\n\r\n{")
        reply = s.recv(200).decode()   # answered at once, not after the client hangs up
        s.close()
        self.assertIn(" 400 ", reply.split("\r\n")[0])

    def test_security_headers_everywhere(self):
        for path in ("/", "/app.js", "/api"):
            with self.subTest(path=path):
                _, h, _ = self.req("GET", path, [("X-authentik-username", "alice")])
                self.assertIn("frame-ancestors 'none'", h["Content-Security-Policy"])
                self.assertEqual(h["X-Frame-Options"], "DENY")
                self.assertEqual(h["Referrer-Policy"], "no-referrer")

    def test_cross_site_post_refused(self):
        status, _, _ = self.req("POST", "/api/labels", [("X-authentik-username", "alice"), ("Sec-Fetch-Site", "cross-site")],
                                body={"label": "x", "match": {"host": "y"}})
        self.assertEqual(status, 403)

    def test_no_third_party_assets(self):
        """The page loads nothing from other hosts, and the CSP allows only this origin for scripts and fonts."""
        for name in ("index.html", "fonts.css", "style.css"):
            with open(os.path.join(REPO_ROOT, "investigator", name)) as fh:
                self.assertNotRegex(fh.read(), r"(src|href)=\"https?://|url\(https?:", name)
        for directive in ("script-src", "font-src"):
            self.assertEqual(server.CSP.split(directive, 1)[1].split(";", 1)[0].split(), ["'self'"], directive)

    def test_vendored_echarts_served_gzipped_and_pinned(self):
        import base64
        import gzip
        import hashlib
        status, h, body = self.req("GET", "/vendor/echarts-5.5.1.min.js", [("X-authentik-username", "alice")])
        self.assertEqual((status, h.get("Content-Encoding"), h["Content-Type"].split(";")[0]),
                         (200, "gzip", "text/javascript"))
        digest = "sha384-" + base64.b64encode(hashlib.sha384(gzip.decompress(body)).digest()).decode()
        self.assertEqual(digest, server.ECHARTS_SRI)   # what the browser checks after decoding
        with open(os.path.join(REPO_ROOT, "investigator", "index.html")) as fh:
            self.assertIn(f'src="vendor/echarts-5.5.1.min.js" integrity="{server.ECHARTS_SRI}"', fh.read())

    def test_vendored_fonts(self):
        with open(os.path.join(REPO_ROOT, "investigator", "fonts.css")) as fh:
            css = fh.read()
        import re
        files = re.findall(r"url\((vendor/[^)]+)\)", css)
        self.assertEqual(len(files), 6)
        for f in files:
            status, h, body = self.req("GET", "/" + f, [("X-authentik-username", "alice")])
            self.assertEqual((status, h["Content-Type"], body[:4]), (200, "font/woff2", b"wOF2"), f)

    def test_vendor_traversal_and_raw_gz(self):
        for path in ("/vendor/../server.py", "/vendor/..%2fserver.py", "/vendor/%2e%2e/server.py"):
            status, _, body = self.req("GET", path, [("X-authentik-username", "alice")])
            self.assertNotIn(b"def authenticate", body, path)   # never the server's source
        status, h, body = self.req("GET", "/vendor/echarts-5.5.1.min.js.gz", [("X-authentik-username", "alice")])
        self.assertEqual((status, body[:2]), (200, b"\x1f\x8b"))

    def test_vendor_files_are_versioned(self):
        for f in os.listdir(os.path.join(REPO_ROOT, "investigator", "vendor")):
            if not f.endswith(".txt"):
                self.assertRegex(f, r"-\d+\.\d+\.\d+[.-]", f)

    def test_missing_vendor_file_is_404(self):
        self.assertEqual(self.req("GET", "/vendor/nope.js", [("X-authentik-username", "alice")])[0], 404)

    def test_busy_is_503(self):
        with mock.patch.object(server, "ROUTES", dict(server.ROUTES, **{"/api/summary": mock.Mock(side_effect=server.Busy("busy"))})):
            self.assertEqual(self.req("GET", "/api/summary", [("X-authentik-username", "alice")])[0], 503)


class TestKeyFollowsOrigin(unittest.TestCase):
    """A saved API key must never be sent to a different server than the one it was saved for."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.p = mock.patch.object(server, "SETTINGS_FILE", os.path.join(self.tmp.name, "s.json"))
        self.p.start()
        self.r = mock.patch.object(server, "check_llm_url", lambda url: True)
        self.r.start()

    def tearDown(self):
        self.p.stop()
        self.r.stop()
        self.tmp.cleanup()

    def key(self):
        return server._load_settings()["alice"]["api_key"]

    def test_new_host_drops_key(self):
        server.api_settings_save("alice", {"base_url": "https://openrouter.ai/api/v1", "model": "m", "api_key": "sk-1234567890ab"})
        server.api_settings_save("alice", {"base_url": "https://attacker.example/v1", "model": "m", "api_key": ""})
        self.assertEqual(self.key(), "")

    def test_same_host_keeps_key(self):
        server.api_settings_save("alice", {"base_url": "https://openrouter.ai/api/v1", "model": "m", "api_key": "sk-1234567890ab"})
        server.api_settings_save("alice", {"base_url": "https://openrouter.ai/api/v1/", "model": "other", "api_key": ""})
        self.assertEqual(self.key(), "sk-1234567890ab")

    def test_scheme_or_port_change_drops_key(self):
        for url in ("http://openrouter.ai/api/v1", "https://openrouter.ai:8443/api/v1"):
            server.api_settings_save("alice", {"base_url": "https://openrouter.ai/api/v1", "model": "m", "api_key": "sk-1234567890ab"})
            server.api_settings_save("alice", {"base_url": url, "model": "m", "api_key": ""})
            self.assertEqual(self.key(), "", url)


class TestLabelEditors(unittest.TestCase):
    def test_only_editors(self):
        with mock.patch.object(server, "LABEL_EDITORS", {"alice"}):
            with self.assertRaises(server.BadRequest):
                server.api_labels_save("bob", {"label": "x", "match": {"host": "y"}})
            with self.assertRaises(server.BadRequest):
                server.api_labels_delete("bob", {"id": "nope"})


if __name__ == "__main__":
    unittest.main()
