"""download.py: requests to outside sites are separate from ClickHouse's, and redirects go to public addresses.

Stdlib only; servers on loopback, nothing leaves the machine."""
import os
import socket
import subprocess
import sys
import threading
import unittest
import urllib.error
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO_ROOT)
import download  # noqa: E402


class Site:
    """A loopback web server that records requests. `location`: answer /moved with a redirect there."""

    def __init__(self, test, body=b"192.0.2.0/24\n"):
        self.requests, self.location = [], ""
        site = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                site.requests.append((self.path, dict(self.headers)))
                moved = self.path == "/moved" or self.path == "/v1/bulk"
                self.send_response(302 if moved else 200)
                if moved:
                    self.send_header("Location", site.location)
                self.send_header("Content-Length", "0" if moved else str(len(body)))
                self.end_headers()
                if not moved:
                    self.wfile.write(body)
            do_POST = do_GET

            def log_message(self, *a):
                pass
        server = HTTPServer(("127.0.0.1", 0), Handler)
        self.port = server.server_port
        self.url = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=server.serve_forever, daemon=True).start()
        test.addCleanup(server.server_close)
        test.addCleanup(server.shutdown)


class WorkersTest(unittest.TestCase):
    """The workers' own functions, in a process with the pod's environment."""

    def setUp(self):
        self.clickhouse, self.site = Site(self), Site(self)
        self.site.location = self.clickhouse.url + "/?query=SELECT+1"

    def run_worker(self, code):
        env = {**os.environ, "CH_URL": self.clickhouse.url, "CH_USER": "writer", "CH_PASSWORD": "pw",
               "ASN_URL": self.site.url + "/moved", "PYTHONPATH": REPO_ROOT}
        return subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=60)

    def test_clickhouse_requests_are_signed_in(self):
        p = self.run_worker("import intel_sync; intel_sync.ch('SELECT 1')")
        self.assertEqual(p.returncode, 0, p.stderr)
        headers = {k.lower(): v for k, v in self.clickhouse.requests[0][1].items()}
        self.assertEqual((headers["x-clickhouse-user"], headers["x-clickhouse-key"]), ("writer", "pw"))

    def test_downloads_stay_on_public_addresses(self):
        url = self.site.url
        for name, code in {
                "list": f"import intel_sync; intel_sync.fetch_list({{'name': 'l', 'url': '{url}/moved'}})",
                "cytr": "import intel_sync, time; time.sleep = lambda s: None; "
                        f"assert intel_sync.cytr_call('{url}', '/v1/bulk', {{'ips': []}}) is None",
                "asn": "import asn_load; asn_load.main()"}.items():
            with self.subTest(name):
                self.site.requests.clear()
                self.run_worker(code)
                self.assertTrue(self.site.requests)
                self.assertEqual(self.clickhouse.requests, [])


class RedirectTest(unittest.TestCase):
    def setUp(self):
        self.site, self.mirror = Site(self), Site(self, b"moved here")
        self.site.location = f"http://mirror.example:{self.mirror.port}/list"

    def fetch(self, *addresses):
        """Follow site -> mirror.example, which resolves to `addresses`; public ones reach the mirror."""
        real_lookup, real_connect = socket.getaddrinfo, socket.create_connection

        def lookup(host, port, *a, **kw):
            if host != "mirror.example":
                return real_lookup(host, port, *a, **kw)
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (addr, port)) for addr in addresses]

        def connect(address, *a, **kw):
            return real_connect(("127.0.0.1", address[1]), *a, **kw)
        with mock.patch.object(socket, "getaddrinfo", lookup), mock.patch.object(socket, "create_connection", connect):
            with download.urlopen(self.site.url + "/moved", timeout=5) as r:
                return r.read()

    def test_public_address_is_followed(self):
        self.assertEqual(self.fetch("1.1.1.1"), b"moved here")

    def test_other_addresses_are_not(self):
        for addresses in (["192.168.0.1"], ["127.0.0.1"], ["169.254.1.1"], ["100.127.0.1"], ["::ffff:10.0.0.1"],
                          ["fd00::1"], ["1.1.1.1", "10.0.0.1"]):
            with self.subTest(addresses), self.assertRaisesRegex(urllib.error.URLError, "configure the final URL"):
                self.fetch(*addresses)
        self.assertEqual(self.mirror.requests, [])

    def test_only_http_is_followed(self):
        self.site.location = "ftp://mirror.example/list"
        with self.assertRaisesRegex(urllib.error.HTTPError, "ftp") as e:
            self.fetch("1.1.1.1")
        e.exception.close()

    def test_configured_url_may_be_local(self):
        with download.urlopen(self.mirror.url + "/list", timeout=5) as r:
            self.assertEqual(r.read(), b"moved here")


if __name__ == "__main__":
    unittest.main()
