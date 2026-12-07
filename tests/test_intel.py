"""intel_sync.py: provider config, blocklist parsing/matching, and the site.toml [intel] table.

Stdlib only. No network or ClickHouse: list downloads use file:// URLs and ClickHouse writes are captured.
"""
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO_ROOT)
import intel_sync  # noqa: E402

spec = importlib.util.spec_from_file_location("render_site", os.path.join(REPO_ROOT, "scripts", "render_site.py"))
rs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rs)

NOW = "2026-12-06 00:00:00"


def blocklist(text, name="l", verdict="malicious"):
    bl = intel_sync.Blocklist(name, verdict)
    for line in text.splitlines():
        bl.add_line(line)
    return bl.finish()


class ValidateTest(unittest.TestCase):
    def test_defaults_and_good_configs(self):
        intel_sync.validate({})
        intel_sync.validate({"provider": "cytr", "dns_sensors": ["netsight_dns"]})
        intel_sync.validate({"provider": "lists", "lists": [{"name": "fh", "url": "https://x.example/l.txt",
                                                              "verdict": "suspicious"}]})

    def test_rejects(self):
        bad = [
            {"provider": "virustotal"},
            {"provider": "lists"},                                         # no lists
            {"provider": "lists", "lists": [{"name": "a", "url": "ftp://x/y"}]},
            {"provider": "lists", "lists": [{"name": "a", "url": "https://x/y", "verdict": "bad"}]},
            {"provider": "lists", "lists": [{"name": "a", "url": "https://x/y"}, {"name": "a", "url": "https://x/z"}]},
            {"provider": "lists", "lists": [{"name": "a b", "url": "https://x/y"}]},
            {"provider": "cytr", "url": "cytr.io"},
            {"provider": "cytr", "dns_sensors": "netsight_dns"},
            {"provider": "cytr", "typo": 1},
        ]
        for cfg in bad:
            with self.subTest(cfg=cfg), self.assertRaises(ValueError):
                intel_sync.validate(cfg)

    def test_unset_env_means_off(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(intel_sync.load_config()["provider"], "none")

    def test_none_never_queries(self):
        with mock.patch.dict(os.environ, {"NETSIGHT_INTEL": '{"provider":"none"}'}), \
             mock.patch.object(intel_sync, "ch") as ch:
            intel_sync.main()
        ch.assert_not_called()


class BlocklistTest(unittest.TestCase):
    def test_formats(self):
        bl = blocklist("""
# FireHOL style
1.2.3.0/24
5.6.7.8
2001:db8::/32
0.0.0.0 evil.example
127.0.0.1 localhost
||ads.example^$third-party
@@||good.example^
example.org##.banner
*.wild.example
bad.example.   # trailing comment
0.0.0.0 c.example ## double-hash comment
1.2.3.4 other-sink.example
||path.example/x^
||imp.example$important
0.0.0.0/0
not a domain
""")
        self.assertEqual(bl.domains, {"evil.example", "ads.example", "wild.example", "bad.example", "c.example",
                                      "other-sink.example", "path.example", "imp.example"})
        self.assertFalse(bl.has_ip("9.9.9.9"))       # 0.0.0.0/0 skipped
        self.assertFalse(bl.has_ip("01.2.3.4"))      # odd candidate: no match, no crash
        self.assertTrue(bl.has_ip("1.2.3.200"))
        self.assertTrue(bl.has_ip("5.6.7.8"))
        self.assertFalse(bl.has_ip("5.6.7.9"))
        self.assertFalse(bl.has_ip("1.2.4.0"))

    def test_merged_ranges(self):
        bl = blocklist("10.0.0.0/25\n10.0.0.128/25\n10.0.0.5\n7.0.0.0/8")
        self.assertEqual(len(bl.starts), 2)
        for ip, hit in (("10.0.0.255", True), ("10.0.1.0", False), ("7.255.255.255", True), ("8.0.0.0", False)):
            self.assertEqual(bl.has_ip(ip), hit, ip)

    def test_parent_domains_not_tld(self):
        bl = blocklist("evil.example\ncom.example")
        self.assertTrue(bl.has_domain("a.b.evil.example"))
        self.assertTrue(bl.has_domain("evil.example"))
        self.assertFalse(bl.has_domain("notevil.example"))
        self.assertFalse(blocklist("example").has_domain("x.example"))   # a bare TLD is never matched

    def test_match_rows(self):
        lists = [blocklist("1.1.1.1\nbad.example", "a", "suspicious"), blocklist("bad.example", "b", "malicious")]
        rows = {r["indicator"]: r for r in intel_sync.match_lists(lists, ["1.1.1.1", "2.2.2.2"],
                                                                  ["x.bad.example", "ok.example"], NOW, "2026-12-06")}
        self.assertEqual((rows["1.1.1.1"]["verdict"], rows["1.1.1.1"]["reputation"], rows["1.1.1.1"]["feeds"]),
                         ("suspicious", 50, ["a"]))
        self.assertEqual((rows["x.bad.example"]["verdict"], rows["x.bad.example"]["feed_count"]), ("malicious", 2))
        self.assertEqual((rows["2.2.2.2"]["listed"], rows["2.2.2.2"]["verdict"]), (False, "clean"))
        self.assertEqual(rows["ok.example"]["kind"], "domain")
        # Every listed verdict clears intel_dict's badge threshold (malicious, or reputation >= 50).
        for r in rows.values():
            if r["listed"]:
                self.assertTrue(r["verdict"] == "malicious" or r["reputation"] >= 50)


class CheckListsTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.good = os.path.join(self.dir.name, "good.txt")
        with open(self.good, "w") as fh:
            fh.write("6.6.6.6\nbad.example\n")

    def tearDown(self):
        self.dir.cleanup()

    def test_downloads_and_saves(self):
        saved = []
        cfg = {"provider": "lists", "lists": [{"name": "g", "url": "file://" + self.good}]}
        intel_sync.check_lists(cfg, ["6.6.6.6", "7.7.7.7"], ["bad.example"], NOW, saved.extend)
        self.assertEqual(sorted((r["indicator"], r["listed"]) for r in saved),
                         [("6.6.6.6", True), ("7.7.7.7", False), ("bad.example", True)])

    def test_failed_list_caches_nothing(self):
        """A list that can't be read must not turn every candidate into a cached 'clean' for 24h."""
        saved = []
        cfg = {"provider": "lists", "lists": [{"name": "g", "url": "file://" + self.good},
                                              {"name": "gone", "url": "file://" + self.good + ".missing"}]}
        with self.assertRaises(SystemExit):   # the Job fails, so a dead list is visible
            intel_sync.check_lists(cfg, ["6.6.6.6"], [], NOW, saved.extend)
        self.assertEqual(saved, [])

    def test_empty_or_error_page_caches_nothing(self):
        for body in ("", "<html><body>Rate limited</body></html>\n"):
            path = os.path.join(self.dir.name, "bad.txt")
            with open(path, "w") as fh:
                fh.write(body)
            saved = []
            cfg = {"provider": "lists", "lists": [{"name": "bad", "url": "file://" + path}]}
            with self.subTest(body=body), self.assertRaises(SystemExit):
                intel_sync.check_lists(cfg, ["6.6.6.6"], [], NOW, saved.extend)
            self.assertEqual(saved, [])

    def test_size_cap(self):
        cfg = {"provider": "lists", "lists": [{"name": "g", "url": "file://" + self.good}]}
        saved = []
        with mock.patch.object(intel_sync, "MAX_LIST_BYTES", 4), self.assertRaises(SystemExit):
            intel_sync.check_lists(cfg, ["6.6.6.6"], [], NOW, saved.extend)
        self.assertEqual(saved, [])


class SiteTomlTest(unittest.TestCase):
    BASE = """
networks = [{ name = "LAN", vlan = 0, ipv4 = "192.168.1.0/24" }]
[[ingest]]
name = "dns"
source = "loki"
parser = "zeek_dns"
"""

    def render(self, extra):
        with tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False) as fh:
            fh.write(self.BASE + extra)
        try:
            s = rs.load(fh.name)
        finally:
            os.unlink(fh.name)
        env = dict(line.split("=", 1) for line in rs.render_env(s).splitlines() if "=" in line and not line.startswith("#"))
        return json.loads(env["NETSIGHT_INTEL"])

    def test_default_is_off(self):
        self.assertEqual(self.render(""), {"provider": "none"})

    def test_lists(self):
        cfg = self.render('[intel]\nprovider = "lists"\n[[intel.lists]]\nname = "fh"\nurl = "https://x.example/fh.netset"\n')
        self.assertEqual(cfg["lists"], [{"name": "fh", "url": "https://x.example/fh.netset"}])

    def test_bad_intel_is_a_site_error(self):
        with self.assertRaises(rs.SiteError):
            self.render('[intel]\nprovider = "lists"\n')

    def test_example_site(self):
        self.assertEqual(rs.load(os.path.join(REPO_ROOT, "example", "site.toml"))["intel"]["provider"], "lists")


if __name__ == "__main__":
    unittest.main()
