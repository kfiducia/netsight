"""The Investigator's Apps tab (server.py api_apps) with ClickHouse stubbed: wiring, which filters reach which
source, the long-range cap on the flow join, and how the two sources are merged."""
import importlib.util
import json
import os
import shutil
import subprocess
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
        cls.calls, cls.replies, cls.kws = [], {}, []

        def ch(sql, params=None, **kw):
            cls.calls.append((sql, params or {}))
            cls.kws.append(kw)
            for marker, rows in cls.replies.items():
                if marker in sql:
                    return [dict(r) for r in rows]
            return []
        cls.server.ch = ch

    def setUp(self):
        self.calls.clear()
        self.replies.clear()
        self.kws.clear()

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

    def test_join_reads_final_with_its_own_time_limit(self):
        """A re-read Snort line that hasn't merged yet mustn't count twice (FINAL), and the join, the heaviest query,
        gets APPS_MAX_TIME_S rather than the default 40 s."""
        self.server.api_apps({"from": ["1796600000"], "to": ["1796621600"]})
        self.assertIn("FROM netsight.appid_raw FINAL", self.sql("LEFT JOIN"))
        i = next(i for i, (s, _) in enumerate(self.calls) if "LEFT JOIN" in s)
        self.assertEqual(self.kws[i]["max_time"], self.server.APPS_MAX_TIME_S)
        self.assertGreater(self.kws[i]["timeout"], self.server.APPS_MAX_TIME_S)
        with open(os.path.join(REPO_ROOT, "schema.sql")) as f:
            self.assertIn("FROM netsight.appid_raw FINAL WHERE ts > now() - INTERVAL 2 DAY", f.read())  # conn.app too


@unittest.skipUnless(shutil.which("node"), "node not installed")
class TestStackData(unittest.TestCase):
    """app.js stackData, behind every stacked bar chart (Crypto, Quantum, Apps): ECharts stacks bars by position in
    each series, so every series needs a value at every time, or the bars above a gap are drawn out of line."""

    def test_every_series_at_every_time(self):
        with open(os.path.join(REPO_ROOT, "investigator", "app.js")) as f:
            js = f.read()
        start = js.index("function stackData(")
        fn = js[start:js.index("\n}\n", start) + 2]
        rows = [{"t": 600, "v": "b", "n": 7}, {"t": 300, "v": "a", "n": 5}, {"t": 900, "v": "a", "n": 1}]
        prog = fn + f"\nprocess.stdout.write(JSON.stringify(stackData({json.dumps(rows)}, ['a', 'b'])));"
        out = subprocess.run(["node", "-e", prog], capture_output=True, text=True, timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(json.loads(out.stdout), [[[300000, 5], [600000, 0], [900000, 1]],
                                                  [[300000, 0], [600000, 7], [900000, 0]]])


if __name__ == "__main__":
    unittest.main()
