"""Traffic labels: rule validation, parameterised SQL, the service dimension/filter, and the rules file.

Stdlib only; loads investigator/server.py by path like test_security.py. No network or ClickHouse.
"""
import importlib.util
import os
import tempfile
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SERVER_PATH = os.path.join(REPO_ROOT, "investigator", "server.py")

_TMP = tempfile.mkdtemp(prefix="labels-test-")
os.environ["STATIC_DIR"] = _TMP
os.environ["LABELS_FILE"] = os.path.join(_TMP, "labels.json")
spec = importlib.util.spec_from_file_location("labels_server", SERVER_PATH)
server = importlib.util.module_from_spec(spec)
spec.loader.exec_module(server)
# Saving a rule asks ClickHouse how much traffic it matches; answer from here instead (no network).
CH_ANSWER = {"n": 7}
server.ch = lambda sql, params=None, **kw: [dict(CH_ANSWER)]


def reset():
    if os.path.exists(server.LABELS_FILE):
        os.remove(server.LABELS_FILE)


class TestCleanMatch(unittest.TestCase):
    def test_normalises(self):
        m = server.clean_match({"host": " SpeedTest. ", "asn": "AS46844", "port": "8080", "ip": "::ffff:1.2.3.4", "domain": ""})
        self.assertEqual(m, {"host": "speedtest", "asn": 46844, "port": 8080, "ip": "1.2.3.4"})

    def test_ipv6_compressed(self):
        self.assertEqual(server.clean_match({"ip": "2001:0DB8:0042:0002:0000:0000:0001:FD02"})["ip"], "2001:db8:42:2::1:fd02")

    def test_rejects(self):
        for bad in ({}, {"port": "443"}, {"host": "a'b"}, {"host": "x y"}, {"asn": "ASx"}, {"port": "70000", "asn": "1"},
                    {"ip": "nope"}, {"evil": "1"}, "notadict"):
            with self.subTest(bad=bad), self.assertRaises(server.BadRequest):
                server.clean_match(bad)


class TestSql(unittest.TestCase):
    def setUp(self):
        reset()

    def test_rule_values_are_parameters_not_sql(self):
        q = server.Q({})
        sql = server.rule_sql(q, {"host": "speedtest", "asn": 46844, "port": 8080})
        self.assertNotIn("speedtest", sql)
        self.assertIn("{p", sql)
        self.assertIn("speedtest", q.params.values())
        self.assertEqual(server.rule_sql(server.Q({}), {}), "")

    def test_domain_matches_itself_or_anything_under_it(self):
        q = server.Q({})
        sql = server.rule_sql(q, {"domain": "0.ubnt.pool.ntp.org"})
        self.assertEqual(list(q.params.values()), ["0.ubnt.pool.ntp.org"])
        self.assertIn("domain = {p0:String} OR lower(rname) = {p0:String} OR endsWith(lower(rname), concat('.', {p0:String}))", sql)

    def test_domain_needs_two_parts(self):
        for bad in ("com", "com.", ".net"):
            with self.subTest(bad=bad), self.assertRaises(server.BadRequest):
                server.clean_match({"domain": bad})
        self.assertEqual(server.clean_match({"domain": "Pool.NTP.org."}), {"domain": "pool.ntp.org"})

    def test_save_reports_matches_and_survives_clickhouse_errors(self):
        r = server.api_labels_save("alice", {"label": "NTP", "match": {"host": "ntp.org"}})
        self.assertEqual(r["matches_24h"], 7)
        saved, server.ch = server.ch, lambda *a, **k: (_ for _ in ()).throw(server.BadRequest("down"))
        try:
            r = server.api_labels_save("alice", {"label": "NTP2", "match": {"host": "ntp.org"}})
        finally:
            server.ch = saved
        self.assertIsNone(r["matches_24h"])
        self.assertEqual([x["label"] for x in r["rules"]], ["NTP", "NTP2"])

    def test_port_filters_take_grouped_values(self):
        q = server.Q({"f": ["svcport:=:tcp/445", "port:!=:UDP/53", "asn:=:as13335"]})
        self.assertEqual(q.filters, [("svcport", "=", "445"), ("port", "!=", "53"), ("asn", "=", "13335")])
        self.assertIn("least(rport, local_port) = {p2:UInt16}", q.where())
        for bad in ("port:=:tcp/x", "port:=:/", "svcport:=:tcp/", "lport:=:445/"):
            with self.subTest(bad=bad), self.assertRaises(server.BadRequest):
                server.Q({"f": [bad]})

    def test_app_dimension_and_filter(self):
        q = server.Q({"f": ["app:=:Netflix"]})
        self.assertIn("app = {p2:String}", q.where())
        key, label, filt = server.DIMS["app"]
        self.assertEqual((key, filt), ("app", "app"))
        self.assertIn("any(app)", label)  # labels are aggregates: group-by and sankey select them unaggregated

    def test_no_rules_means_empty_label(self):
        q = server.Q({})
        self.assertEqual(q.label(), "''")
        self.assertIn("domain", q.service())

    def test_label_is_multiif_and_quoted_label_stays_a_parameter(self):
        server.api_labels_save("alice", {"label": "Speed'); DROP TABLE x;--", "match": {"host": "speedtest"}})
        q = server.Q({})
        lab = q.label()
        self.assertTrue(lab.startswith("multiIf("))
        self.assertNotIn("DROP", lab)
        self.assertIn("Speed'); DROP TABLE x;--", q.params.values())

    def test_service_filter_substitutes_expression(self):
        server.api_labels_save("alice", {"label": "Speedtest", "match": {"host": "speedtest"}})
        q = server.Q({"f": ["service:=:Speedtest"]})
        w = q.where()
        self.assertNotIn("{service}", w)
        self.assertIn("multiIf(", w)
        self.assertIn("Speedtest", q.params.values())

    def test_dim_service(self):
        expr, label, fkey = server.dim(server.Q({}), "service")
        self.assertNotIn("{service}", expr + label)
        self.assertEqual(fkey, "service")
        self.assertEqual(server.dim(server.Q({}), "org"), server.DIMS["org"])


class TestRulesFile(unittest.TestCase):
    def setUp(self):
        reset()

    def test_save_edit_delete(self):
        r = server.api_labels_save("alice", {"label": "Speedtest", "match": {"host": "speedtest"}})["rule"]
        self.assertEqual(server.load_labels()[0]["label"], "Speedtest")
        self.assertEqual(oct(os.stat(server.LABELS_FILE).st_mode & 0o777), "0o600")
        server.api_labels_save("alice", {"id": r["id"], "label": "Ookla speedtest", "match": {"host": "speedtest", "port": "8080"}})
        rules = server.load_labels()
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0]["match"], {"host": "speedtest", "port": 8080})
        self.assertEqual(server.api_labels_delete("alice", {"id": r["id"]})["rules"], [])
        with self.assertRaises(server.BadRequest):
            server.api_labels_delete("alice", {"id": r["id"]})

    def test_bad_label_and_unknown_id(self):
        with self.assertRaises(server.BadRequest):
            server.api_labels_save("alice", {"label": "", "match": {"host": "x"}})
        with self.assertRaises(server.BadRequest):
            server.api_labels_save("alice", {"label": "a\nb", "match": {"host": "x"}})
        with self.assertRaises(server.BadRequest):
            server.api_labels_save("alice", {"id": "nope", "label": "a", "match": {"host": "x"}})

    def test_malformed_rules_are_skipped_and_saving_still_works(self):
        for content in ('{"rules":[{"id":"a","match":{"host":"x"}}, "junk", {"label":"ok","match":{"host":"y"}}]}', "[]", "{not json"):
            with self.subTest(content=content):
                with open(server.LABELS_FILE, "w") as fh:
                    fh.write(content)
                server.Q({}).label()  # must not raise
                server.api_labels_save("alice", {"label": "New", "match": {"host": "z"}})
                self.assertIn("New", [r["label"] for r in server.load_labels()])

    def test_non_ascii_digits_are_a_400(self):
        with self.assertRaises(server.BadRequest):
            server.clean_match({"port": "\u00b2", "asn": "1"})

    def test_corrupt_file_is_ignored(self):
        with open(server.LABELS_FILE, "w") as fh:
            fh.write("{not json")
        self.assertEqual(server.load_labels(), [])
        self.assertEqual(server.Q({}).label(), "''")

    def test_routes_registered(self):
        self.assertIs(server.USER_GET_ROUTES["/api/labels"], server.api_labels_get)
        self.assertIs(server.POST_ROUTES["/api/labels"], server.api_labels_save)
        self.assertIs(server.POST_ROUTES["/api/labels/delete"], server.api_labels_delete)


if __name__ == "__main__":
    unittest.main()
