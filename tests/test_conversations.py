"""Connections grouped into conversations (/api/conversations) and one conversation's connections.

Stdlib only; loads investigator/server.py by path like test_labels.py. No network or ClickHouse: the SQL
is captured and checked for shape and for every request value being a bound parameter.
"""
import importlib.util
import os
import tempfile
import time
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SERVER_PATH = os.path.join(REPO_ROOT, "investigator", "server.py")

_TMP = tempfile.mkdtemp(prefix="conversations-test-")
os.environ["STATIC_DIR"] = _TMP
os.environ["LABELS_FILE"] = os.path.join(_TMP, "labels.json")
spec = importlib.util.spec_from_file_location("conversations_server", SERVER_PATH)
server = importlib.util.module_from_spec(spec)
spec.loader.exec_module(server)

SENT = []


def fake_ch(sql, params=None, **kw):
    SENT.append((sql, dict(params or {})))
    return []


server.ch = fake_ch
NOW = int(time.time())


def qs(**kw):
    base = {"from": [str(NOW - 3600)], "to": [str(NOW)]}
    base.update({k: [v] for k, v in kw.items()})
    return base


class TestConversations(unittest.TestCase):
    def setUp(self):
        SENT.clear()

    def test_route_registered(self):
        self.assertIs(server.ROUTES["/api/conversations"], server.api_conversations)

    def test_groups_by_device_remote_proto_port(self):
        server.api_conversations(qs())
        sql, _ = SENT[0]
        self.assertIn("GROUP BY mac, remote__, proto, port__", sql)
        self.assertIn(f"{server.CONV_REMOTE} AS remote__", sql)
        self.assertIn(f"{server.CONV_PORT} AS port__", sql)
        # Internet scope by default, like the other views.
        self.assertIn("direction IN ('in', 'out')", sql)

    def test_app_prefers_an_application_over_a_protocol(self):
        server.api_conversations(qs())
        sql, params = SENT[0]
        # The non-generic name wins over a protocol name; the generic list is a bound array parameter.
        self.assertIn("argMaxIf(app, NOT has({p", sql)
        generic = [v for v in params.values() if isinstance(v, str) and v.startswith("[")]
        self.assertEqual(len(generic), 1)
        self.assertIn("'HTTPS'", generic[0])
        self.assertIn("'SSL client'", generic[0])

    def test_sort_and_limit(self):
        server.api_conversations(qs(sort="bytes", limit="5000"))
        self.assertIn("ORDER BY down__ + up__ DESC LIMIT 2000", SENT[-1][0])
        server.api_conversations(qs(sort="conns"))
        self.assertIn("ORDER BY conns__ DESC LIMIT 800", SENT[-1][0])
        # Anything else falls back to most recent, never into the SQL.
        server.api_conversations(qs(sort="1; DROP TABLE x"))
        self.assertIn("ORDER BY last__ DESC", SENT[-1][0])
        self.assertNotIn("DROP", SENT[-1][0])


class TestOneConversation(unittest.TestCase):
    def setUp(self):
        SENT.clear()

    def conv(self, **over):
        c = {"c_mac": "02:00:00:00:00:01", "c_remote": "example.com", "c_proto": "TCP", "c_port": "443"}
        c.update(over)
        return qs(**c)

    def test_without_a_conversation_is_unchanged(self):
        server.api_connections(qs())
        self.assertNotIn(server.CONV_REMOTE, SENT[0][0])

    def test_narrows_to_the_conversation_with_bound_values(self):
        server.api_connections(self.conv(c_remote="evil' OR 1=1 --"))
        sql, params = SENT[0]
        self.assertIn(f"{server.CONV_REMOTE} = {{p", sql)
        self.assertIn(f"{server.CONV_PORT} = {{p", sql)
        self.assertNotIn("evil", sql)
        self.assertIn("evil' OR 1=1 --", params.values())
        self.assertIn(443, params.values())
        self.assertIn("direction IN ('in', 'out')", sql)

    def test_needs_all_four_keys_and_a_numeric_port(self):
        with self.assertRaises(server.BadRequest):
            server.api_connections(qs(c_mac="02:00:00:00:00:01"))
        for bad in ("https", "²", "70000"):
            with self.assertRaises(server.BadRequest, msg=bad):
                server.api_connections(self.conv(c_port=bad))


if __name__ == "__main__":
    unittest.main()
