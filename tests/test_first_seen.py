"""When keys were first seen: POST /api/firstseen, /api/group no longer scanning history, and the schema.

Stdlib only; loads investigator/server.py by path like test_labels.py. No network or ClickHouse: SQL is
captured. The schema's ClickHouse behaviour (fill guard, refreshable view, merges) needs a real server.
"""
import importlib.util
import os
import re
import tempfile
import time
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SERVER_PATH = os.path.join(REPO_ROOT, "investigator", "server.py")
SCHEMA = open(os.path.join(REPO_ROOT, "schema.sql")).read()

_TMP = tempfile.mkdtemp(prefix="first-seen-test-")
os.environ["STATIC_DIR"] = _TMP
os.environ["LABELS_FILE"] = os.path.join(_TMP, "labels.json")
spec = importlib.util.spec_from_file_location("first_seen_server", SERVER_PATH)
server = importlib.util.module_from_spec(spec)
spec.loader.exec_module(server)

SENT = []
ANSWER = []


def fake_ch(sql, params=None, **kw):
    SENT.append((sql, dict(params or {})))
    return [dict(r) for r in ANSWER]


server.ch = fake_ch
NOW = int(time.time())


class TestFirstSeenEndpoint(unittest.TestCase):
    def setUp(self):
        SENT.clear()
        ANSWER.clear()

    def test_route_is_a_post(self):
        self.assertIs(server.POST_ROUTES["/api/firstseen"], server.api_firstseen)
        self.assertNotIn("/api/firstseen", server.ROUTES)

    def test_looks_up_the_table_with_bound_values(self):
        ANSWER.append({"key": "example.com", "ever": NOW - 86400})
        out = server.api_firstseen("alice", {"by": "domain", "keys": ["example.com", "x' OR 1=1 --"]})
        self.assertEqual(out, {"by": "domain", "ever": {"example.com": NOW - 86400}})
        sql, params = SENT[0]
        self.assertIn("FROM netsight.first_seen", sql)
        self.assertNotIn("netsight.conn", sql)
        self.assertNotIn("example.com", sql)
        self.assertIn("domain", params.values())

    def test_no_keys_no_query(self):
        self.assertEqual(server.api_firstseen("alice", {"by": "ip", "keys": []}), {"by": "ip", "ever": {}})
        self.assertEqual(SENT, [])

    def test_rejects_bad_input(self):
        for body in ({"by": "service", "keys": ["a"]}, {"by": "nope", "keys": ["a"]}, {"by": "ip", "keys": "a"},
                     {"by": "ip", "keys": [1]}, {"by": "ip", "keys": ["a"] * (server.FIRST_SEEN_MAX_KEYS + 1)}):
            with self.assertRaises(server.BadRequest, msg=body):
                server.api_firstseen("alice", body)

    def test_group_no_longer_scans_history(self):
        ANSWER.append({"key": "example.com", "first": NOW - 60})
        out = server.api_group({"by": ["domain"], "from": [str(NOW - 3600)], "to": [str(NOW)]})
        self.assertEqual(len(SENT), 1, "one query: the list only")
        self.assertNotIn("45 DAY", SENT[0][0])
        self.assertNotIn("first_ever", out["rows"][0])


class TestFirstSeenSchema(unittest.TestCase):
    def test_every_dimension_is_kept(self):
        # The table's dims must be the ones the endpoint accepts, spelled the same way.
        fill = SCHEMA[SCHEMA.index("INSERT INTO netsight.first_seen"):]
        fill = fill[:fill.index(";")]
        dims = re.findall(r"\('(\w+)', ", fill)
        self.assertEqual(sorted(dims), sorted(server.FIRST_SEEN_DIMS))

    def test_keys_are_spelled_as_the_investigator_groups(self):
        # Each dim's key expression must be the one api_group groups by, or lookups silently miss.
        fill = SCHEMA[SCHEMA.index("INSERT INTO netsight.first_seen"):]
        arr = fill[fill.index("ARRAY JOIN [") + len("ARRAY JOIN ["):fill.index("] AS d")]
        exprs = dict(re.findall(r"\('(\w+)', (.+?)\)(?=, \(|$)", " ".join(arr.split())))
        for d in server.FIRST_SEEN_DIMS:
            want = server.DIMS[d][0]
            if d == "org":  # network 0 (unknown) is left out: if(asn = 0, '', toString(asn))
                self.assertEqual(exprs[d], f"if({want} = 0, '', toString({want}))")
            else:
                self.assertEqual(exprs[d], want, d)

    def test_section_is_last(self):
        # The fill is the heaviest statement: a failure must not stop the rest of the schema applying.
        self.assertGreater(SCHEMA.index("INSERT INTO netsight.first_seen"), SCHEMA.index("CREATE TABLE IF NOT EXISTS netsight.intel"))

    def test_refresh_keys_on_end_time(self):
        mv = SCHEMA[SCHEMA.index("CREATE MATERIALIZED VIEW IF NOT EXISTS netsight.first_seen_mv"):]
        self.assertIn("ts_end > now() - INTERVAL 3 HOUR", mv)

    def test_fill_and_refresh_use_the_same_keys(self):
        fill = SCHEMA[SCHEMA.index("INSERT INTO netsight.first_seen"):]
        mv = SCHEMA[SCHEMA.index("CREATE MATERIALIZED VIEW IF NOT EXISTS netsight.first_seen_mv"):]
        arr = lambda s: s[s.index("ARRAY JOIN"):s.index("AS d")]
        self.assertEqual(arr(fill), arr(mv))

    def test_fill_runs_only_without_history_and_before_the_view(self):
        self.assertIn("(SELECT count() FROM netsight.first_seen WHERE first < now() - INTERVAL 1 DAY) = 0", SCHEMA)
        # The view's first refresh would give the table rows; the fill must come first.
        self.assertLess(SCHEMA.index("INSERT INTO netsight.first_seen"),
                        SCHEMA.index("CREATE MATERIALIZED VIEW IF NOT EXISTS netsight.first_seen_mv"))
        self.assertIn("REFRESH EVERY 1 HOUR APPEND TO netsight.first_seen", SCHEMA)


if __name__ == "__main__":
    unittest.main()
