"""The app shell: its own scripts and stylesheets get content-hash URLs, so a deploy can't leave a
browser running a cached old app.js against the new page. Stdlib only, no network."""
import hashlib
import importlib.util
import os
import tempfile
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SERVER_PATH = os.path.join(REPO_ROOT, "investigator", "server.py")

_TMP = tempfile.mkdtemp(prefix="static-test-")
os.environ["STATIC_DIR"] = _TMP
os.environ["LABELS_FILE"] = os.path.join(_TMP, "labels.json")
spec = importlib.util.spec_from_file_location("static_server", SERVER_PATH)
server = importlib.util.module_from_spec(spec)
spec.loader.exec_module(server)


class TestVersionedShell(unittest.TestCase):
    def test_versions_own_assets_only(self):
        with open(os.path.join(_TMP, "app.js"), "wb") as fh:
            fh.write(b"console.log(1)")
        h = hashlib.sha256(b"console.log(1)").hexdigest()[:12].encode()
        html = (b'<link rel="stylesheet" href="missing.css"><script src="vendor/echarts.min.js" integrity="x"></script>'
                b'<script src="app.js"></script><a href="https://example.com/x.js">')
        out = server.versioned_shell(html)
        self.assertIn(b'src="app.js?v=' + h + b'"', out)
        self.assertIn(b'href="missing.css"', out)            # no file: left alone
        self.assertIn(b'src="vendor/echarts.min.js"', out)    # vendor files carry their version in the name
        self.assertIn(b'href="https://example.com/x.js"', out)

    def test_real_shell_versions_every_local_asset(self):
        static = os.path.join(REPO_ROOT, "investigator")
        old, server.STATIC_DIR = server.STATIC_DIR, static
        try:
            with open(os.path.join(static, "index.html"), "rb") as fh:
                out = server.versioned_shell(fh.read())
        finally:
            server.STATIC_DIR = old
        for name in (b"app.js", b"ports.js", b"style.css", b"fonts.css"):
            self.assertIn(b'"' + name + b"?v=", out, name)


if __name__ == "__main__":
    unittest.main()
