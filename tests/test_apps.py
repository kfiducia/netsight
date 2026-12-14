"""The Investigator's Apps tab (server.py api_apps) with ClickHouse stubbed: wiring, which filters reach which
source, the long-range cap on the flow join, and how the two sources are merged."""
import importlib.util
import os
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestAppsTab(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.mkdtemp(prefix="apps-tab-test-")
        os.environ.setdefault("STATIC_DIR", tmp)
        os.environ.setdefault("LABELS_FILE", os.path.join(tmp, "labels.json"))
        spec = importlib.util.spec_from_file_location("apps_tab_server", os.path.join(REPO_ROOT, "investigator", "server.py"))
        cls.server = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.server)
        cls.calls, cls.replies = [], {}

        def ch(sql, params=None, **kw):
            cls.calls.append((sql, params or {}))
            for marker, rows in cls.replies.items():
                if marker in sql:
                    return [dict(r) for r in rows]
            return []
        cls.server.ch = ch

    def setUp(self):
        self.calls.clear()
        self.replies.clear()

    def sql(self, marker):
        return next(s for s, _ in self.calls if marker in s)

    def test_wired(self):
        self.assertIs(self.server.ROUTES["/api/apps"], self.server.api_apps)
        self.assertIn("apps", self.server.ASK_VIEW_TABS)
        with open(os.path.join(REPO_ROOT, "investigator", "index.html")) as f:
            self.assertIn('data-t="apps"', f.read())
        with open(os.path.join(REPO_ROOT, "investigator", "app.js")) as f:
            self.assertIn("apps: viewApps", f.read())

    def test_filters(self):
        """The app filter applies to the joined app (the conn view's app column only covers 2 days) and to Snort's
        totals; every other filter applies to the flow side only, and is reported as not applied to the totals."""
        qs = {"from": ["1796600000"], "to": ["1796621600"],
              "f": ["app:=:GitHub", "app:!=:HTTPS", "device:=:02:00:00:00:00:21"]}
        d = self.server.api_apps(qs)
        self.assertEqual(d["stats_ignored"], ["device"])
        join = self.sql("LEFT JOIN")
        flow_side = join[join.index("FROM (SELECT"):join.index("LEFT JOIN")]
        self.assertIn("mac = {", flow_side)
        self.assertNotIn("app =", flow_side)                         # not the 2-day dictionary column
        self.assertIn("has({", join[join.index(") AS a ON"):])       # on the joined name instead
        self.assertIn("NOT has({", join)
        stats = self.sql("SELECT app, sum(tx_bytes)")
        self.assertIn("FINAL", stats)
        self.assertIn("has({", stats)
        self.assertNotIn("mac", stats)

    def test_join_range(self):
        """Short ranges join everything (Snort's names looked up APPS_LOOKBACK_S earlier); long ones only the last
        APPS_JOIN_MAX_S, and say so."""
        s = self.server
        d = s.api_apps({"from": ["1796600000"], "to": ["1796621600"]})
        self.assertIsNone(d["join_from"])
        params = self.calls[0][1]
        self.assertIn(1796600000 - s.APPS_LOOKBACK_S, params.values())
        self.assertIn(1796621600 + s.APPS_GRACE_S, params.values())   # Snort's record may come a little later
        self.calls.clear()
        d = s.api_apps({"from": [str(1796621600 - 30 * 86400)], "to": ["1796621600"]})
        self.assertEqual(d["join_from"], 1796621600 - s.APPS_JOIN_MAX_S)
        params = self.calls[0][1]
        self.assertIn(1796621600 - s.APPS_JOIN_MAX_S, params.values())
        self.assertIn(1796621600 - s.APPS_JOIN_MAX_S - s.APPS_LOOKBACK_S, params.values())

    def test_merge(self):
        """Per app: Snort's totals next to the flow join's devices, connections and bytes; not-identified rows count
        towards the totals but aren't an app or a device row."""
        mac1, mac2 = "02:00:00:00:00:01", "02:00:00:00:00:02"
        self.replies["LEFT JOIN"] = [
            {"mac": mac1, "device": "nas", "vlan": "LAN", "app": "GitHub", "conns": 3, "down": 100, "up": 10, "last": 5},
            {"mac": mac2, "device": "laptop", "vlan": "LAN", "app": "GitHub", "conns": 1, "down": 50, "up": 5, "last": 9},
            {"mac": mac2, "device": "laptop", "vlan": "LAN", "app": "", "conns": 4, "down": 40, "up": 4, "last": 7},
            {"mac": mac1, "device": "nas", "vlan": "LAN", "app": "Ubuntu", "conns": 1, "down": 500, "up": 1, "last": 2}]
        self.replies["SELECT app, sum(tx_bytes)"] = [{"app": "Netflix", "tx": 10, "rx": 990},
                                                     {"app": "GitHub", "tx": 20, "rx": 180}]
        d = self.server.api_apps({"from": ["1796600000"], "to": ["1796621600"]})
        s = d["summary"]
        self.assertEqual((s["apps"], s["snort_bytes"], s["flow_bytes"], s["named_bytes"]), (3, 1200, 710, 666))
        self.assertEqual((s["conns"], s["named_conns"], s["devices"], s["named_devices"]), (9, 5, 2, 2))
        apps = {a["app"]: a for a in d["apps"]}
        self.assertEqual([a["app"] for a in d["apps"]], ["Netflix", "Ubuntu", "GitHub"])  # Snort's bytes, else flow bytes
        self.assertEqual((apps["GitHub"]["devices"], apps["GitHub"]["conns"], apps["GitHub"]["snort"]), (2, 4, 200))
        self.assertEqual((apps["Netflix"]["devices"], apps["Netflix"]["snort"]), (0, 1000))
        self.assertEqual([(r["mac"], r["app"]) for r in d["devices"]], [(mac1, "Ubuntu"), (mac1, "GitHub"), (mac2, "GitHub")])
        self.assertEqual(d["top"], ["Netflix", "GitHub", self.server.APPS_OTHER])
        self.assertIn("toStartOfInterval", self.sql("toStartOfInterval"))

    def test_trend_filled(self):
        """ECharts stacks bars by position, not time: every series needs a value at every time, or bars float."""
        self.replies["SELECT app, sum(tx_bytes)"] = [{"app": "GitHub", "tx": 1, "rx": 1}]
        self.replies["toStartOfInterval"] = [{"t": 300, "v": "GitHub", "n": 5}, {"t": 600, "v": "(other apps)", "n": 7}]
        d = self.server.api_apps({"from": ["0"], "to": ["900"]})
        self.assertEqual(sorted((r["t"], r["v"], r["n"]) for r in d["trend"]),
                         [(300, "(other apps)", 0), (300, "GitHub", 5), (600, "(other apps)", 7), (600, "GitHub", 0)])
        self.assertEqual([r["t"] for r in d["trend"]], [300, 300, 600, 600])


if __name__ == "__main__":
    unittest.main()
