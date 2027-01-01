"""chauth: ClickHouse credentials go to ClickHouse and nowhere else; every pod that talks to ClickHouse
gets them from the Secret."""
import os
import re
import shutil
import subprocess
import sys
import unittest
import urllib.error
import urllib.request
from unittest import mock

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO_ROOT)
import chauth  # noqa: E402


class ChauthTest(unittest.TestCase):
    def headers_for(self, url):
        handler = chauth._ClickHouseAuth("http://ch.example:8123", "writer", "pw")
        req = urllib.request.Request(url)
        handler.http_request(req)
        return dict(req.unredirected_hdrs)

    def test_only_clickhouse_gets_credentials(self):
        self.assertEqual(self.headers_for("http://ch.example:8123/?query=SELECT+1"),
                         {"X-clickhouse-user": "writer", "X-clickhouse-key": "pw"})
        for other in ("http://ch.example:8124/", "http://ch.example:8123.evil.example/", "https://cytr.io/v1/bulk",
                      "http://loki-gateway.monitoring/loki/api/v1/query_range"):
            with self.subTest(url=other):
                self.assertEqual(self.headers_for(other), {})

    def sent(self, env):
        """The headers and URL of a request through chauth.opener()."""
        seen = []

        class Recorder(urllib.request.HTTPHandler):
            def http_open(self, req):
                seen.append(req)
                raise urllib.error.URLError("recorded")
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(urllib.request, "HTTPHandler", Recorder), \
                mock.patch.object(urllib.request, "install_opener") as install:
            with self.assertRaises(urllib.error.URLError):
                chauth.opener("http://ch.example:8123").open("http://ch.example:8123/?query=SELECT+1")
        install.assert_not_called()
        return dict(seen[0].unredirected_hdrs), seen[0].full_url

    def test_no_env_no_credentials(self):
        headers, _ = self.sent({})
        self.assertFalse([h for h in headers if h.lower().startswith("x-clickhouse")])

    def test_password_in_header_never_in_url(self):
        headers, url = self.sent({"CH_USER": "writer", "CH_PASSWORD": "pw"})
        self.assertEqual(headers["X-clickhouse-key"], "pw")
        self.assertNotIn("pw", url)


@unittest.skipUnless(shutil.which("kubectl"), "kubectl not installed")
class EveryClickHouseClientHasCredentials(unittest.TestCase):
    def test_manifests(self):
        """Each container that runs a ClickHouse client (a worker script or clickhouse-client) gets its
        password from netsight-clickhouse-auth, and ClickHouse servers get the ones users.xml reads."""
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            for f in ("kustomization.yaml", "site.sql", "site.env"):
                shutil.copy(os.path.join(REPO_ROOT, "example", f), d)
            os.symlink(REPO_ROOT, os.path.join(d, "base"))
            yaml = subprocess.run(["kubectl", "kustomize", d], capture_output=True, text=True, check=True).stdout
        clients = ("/app/ingest.py", "/app/flow2ch.py", "/app/asn_load.py", "/app/intel_sync.py",
                   "/app/server.py", "/app/rita_feed.py", "clickhouse-client --host")
        checked = 0
        for doc in yaml.split("\n---\n"):
            n_clients = sum(len(re.findall(r"(?<!mountPath: )" + re.escape(c), doc)) for c in clients[:-1])
            n_clients += 1 if clients[-1] in doc else 0   # the schema Job calls it several times, one container
            n_refs = doc.count("name: netsight-clickhouse-auth")
            name = re.search(r"^  name: (\S+)", doc, re.M)
            self.assertGreaterEqual(n_refs, n_clients, f"{name and name.group(1)}: a ClickHouse client without a password")
            checked += n_clients
        self.assertGreaterEqual(checked, 7)


if __name__ == "__main__":
    unittest.main()
