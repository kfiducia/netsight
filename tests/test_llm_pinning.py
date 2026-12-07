"""The LLM call connects only to the address the SSRF guard approved (no second DNS lookup to rebind),
sends the URL's own host name, and never follows redirects. Stdlib only; a local HTTP server stands in
for the LLM."""
import http.server
import importlib.util
import json
import os
import socket
import threading
import unittest
from unittest import mock

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
spec = importlib.util.spec_from_file_location("inv_server_pin", os.path.join(REPO_ROOT, "investigator", "server.py"))
server = importlib.util.module_from_spec(spec)
spec.loader.exec_module(server)


class _Handler(http.server.BaseHTTPRequestHandler):
    seen = []
    status = 200

    def do_POST(self):
        _Handler.seen.append((self.path, self.headers.get("Host"), self.rfile.read(int(self.headers["Content-Length"]))))
        if _Handler.status == 302:
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/")
            self.end_headers()
            return
        body = json.dumps({"choices": [{"message": {"content": "OK"}}], "model": "m"}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class PinningTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()

    def setUp(self):
        _Handler.seen, _Handler.status = [], 200
        self.cfg = {"base_url": f"http://llm.invalid:{self.port}/v1", "model": "m", "api_key": "sk-secret"}

    def test_connects_to_the_checked_address_only(self):
        """llm.invalid never resolves: reaching the server proves no second lookup happened."""
        with mock.patch.object(server, "resolve_llm_url", lambda url: (False, ["127.0.0.1"])):
            text, model, _ = server.llm_chat(self.cfg, [{"role": "user", "content": "hi"}], timeout=5)
        self.assertEqual(text, "OK")
        path, host, body = _Handler.seen[0]
        self.assertEqual(path, "/v1/chat/completions")
        self.assertEqual(host, f"llm.invalid:{self.port}")
        self.assertEqual(json.loads(body)["model"], "m")

    def test_redirects_are_refused(self):
        _Handler.status = 302
        with mock.patch.object(server, "resolve_llm_url", lambda url: (False, ["127.0.0.1"])):
            with self.assertRaises(server.BadRequest) as cm:
                server.llm_chat(self.cfg, [{"role": "user", "content": "hi"}], timeout=5)
        self.assertIn("302", str(cm.exception))
        self.assertEqual(len(_Handler.seen), 1)

    def test_rebinding_answer_is_refused(self):
        """A name that resolves to a public and an internal address is refused outright."""
        infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
                 (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.43.0.10", 443))]
        with mock.patch.object(server.socket, "getaddrinfo", lambda *a, **k: infos):
            with self.assertRaises(server.BadRequest):
                server.resolve_llm_url("https://evil.example/v1")

    def test_dead_first_address_falls_back(self):
        """Dual-stack: an unreachable first address (dead IPv6 path) falls back to the next checked one."""
        dead = socket.socket()
        dead.bind(("127.0.0.1", 0))
        dead_port = dead.getsockname()[1]
        dead.close()   # nothing listens there now
        conn = server._PinnedHTTPConnection("llm.invalid", self.port, ["127.0.0.2", "127.0.0.1"], 2)
        with mock.patch.object(server.socket, "create_connection",
                               side_effect=[ConnectionRefusedError("dead"), socket.create_connection(("127.0.0.1", self.port))]):
            conn.connect()
        conn.close()
        self.assertTrue(dead_port)

    def test_slow_drip_hits_the_deadline(self):
        """A server that answers one byte at a time can't hold an LLM slot past the call's deadline."""
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        def drip():
            c, _ = srv.accept()
            c.recv(65536)
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n")
            try:
                for _ in range(20):
                    c.sendall(b"x")
                    threading.Event().wait(0.4)
            except OSError:
                pass
            c.close()
        threading.Thread(target=drip, daemon=True).start()
        cfg = dict(self.cfg, base_url=f"http://llm.invalid:{port}/v1")
        with mock.patch.object(server, "resolve_llm_url", lambda url: (False, ["127.0.0.1"])):
            with self.assertRaises(server.BadRequest) as cm:
                server.llm_chat(cfg, [{"role": "user", "content": "hi"}], timeout=2)
        self.assertIn("unreachable", str(cm.exception))
        srv.close()

    def test_oversized_answer_refused(self):
        with mock.patch.object(server, "resolve_llm_url", lambda url: (False, ["127.0.0.1"])), \
             mock.patch.object(server, "LLM_MAX_RESPONSE", 10):
            with self.assertRaises(server.BadRequest) as cm:
                server.llm_chat(self.cfg, [{"role": "user", "content": "hi"}], timeout=5)
        self.assertIn("larger than", str(cm.exception))

    def test_loopback_refused(self):
        with self.assertRaises(server.BadRequest):
            server.resolve_llm_url(f"http://127.0.0.1:{self.port}/v1")

    def test_key_never_in_errors(self):
        with mock.patch.object(server, "resolve_llm_url", lambda url: (False, ["127.0.0.1"])), \
             mock.patch.object(server, "_pinned_post", side_effect=OSError("boom sk-secret")):
            with self.assertRaises(server.BadRequest) as cm:
                server.llm_chat(self.cfg, [{"role": "user", "content": "hi"}], timeout=5)
        self.assertNotIn("sk-secret", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
