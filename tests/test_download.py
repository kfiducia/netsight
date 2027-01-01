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
        self.site, self.other = Site(self), Site(self)
        self.site.location = self.other.url + "/list"

    def run_worker(self, code):
        env = {**os.environ, "CH_URL": self.site.url, "CH_USER": "writer", "CH_PASSWORD": "pw",
               "ASN_URL": self.site.url + "/moved", "PYTHONPATH": REPO_ROOT}
        return subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=60)

    def test_clickhouse_requests_are_signed_in(self):
        p = self.run_worker("import intel_sync; intel_sync.ch('SELECT 1')")
        self.assertEqual(p.returncode, 0, p.stderr)
        headers = {k.lower(): v for k, v in self.site.requests[0][1].items()}
        self.assertEqual((headers["x-clickhouse-user"], headers["x-clickhouse-key"]), ("writer", "pw"))

    def test_workers_use_the_download_helper(self):
        """Each worker's download goes through download.py: a redirect to a local server isn't followed."""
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
                self.assertEqual(self.other.requests, [])

    def test_asn_table_size(self):
        import gzip
        big = Site(self, gzip.compress(b"x" * 300_000))
        p = self.run_worker(f"import asn_load; asn_load.SRC = '{big.url}/t'; asn_load.MAX_UNPACKED = 200_000; asn_load.main()")
        self.assertIn("bytes unpacked; refusing", p.stderr)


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
            return self.read(self.site.url + "/moved")

    def read(self, url, max_bytes=1000, total=5):
        return download.read(url, max_bytes, timeout=5, total=total)

    def test_public_address_is_followed(self):
        for address in ("1.1.1.1", "2606:4700:4700::1111", "::ffff:1.1.1.1"):
            with self.subTest(address):
                self.assertEqual(self.fetch(address), b"moved here")

    def test_other_addresses_are_not(self):
        for addresses in (["192.168.0.1"], ["127.0.0.1"], ["169.254.1.1"], ["100.127.0.1"], ["::ffff:10.0.0.1"],
                          ["fd00::1"], ["224.0.1.1"], ["ff0e::1"], ["fec0::1"], ["::1.1.1.1"], ["::ffff:0:1.1.1.1"], ["64:ff9b::a00:1"], ["1.1.1.1", "10.0.0.1"]):
            with self.subTest(addresses), self.assertRaisesRegex(urllib.error.URLError, "configure the final URL"):
                self.fetch(*addresses)
        self.assertEqual(self.mirror.requests, [])

    def test_only_http_is_followed(self):
        self.site.location = "ftp://mirror.example/list"
        with self.assertRaisesRegex(urllib.error.HTTPError, "ftp") as e:
            self.fetch("1.1.1.1")
        e.exception.close()

    def test_configured_url_may_be_local(self):
        self.assertEqual(self.read(self.mirror.url + "/list"), b"moved here")

    def test_limits(self):
        url = self.mirror.url + "/list"
        self.assertEqual(self.read(url, max_bytes=10), b"moved here")
        with self.assertRaisesRegex(ValueError, "larger than 9 bytes"):
            self.read(url, max_bytes=9)
        with self.assertRaises(TimeoutError):
            self.read(url, total=-1)


if __name__ == "__main__":
    unittest.main()
