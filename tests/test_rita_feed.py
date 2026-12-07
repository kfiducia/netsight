import importlib.util
import os
import tempfile
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TEMPLATE = os.path.join(REPO_ROOT, "rita", "config.hjson")


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


rita_feed = load_module("rita_feed", os.path.join(REPO_ROOT, "rita", "rita_feed.py"))


def fake_ch(prefixes):
    return lambda sql, params: iter([{"prefix": p} for p in prefixes])


class TestRenderConfig(unittest.TestCase):
    def setUp(self):
        self._orig = rita_feed.ch_rows
        self.tmp = tempfile.TemporaryDirectory()
        self.out = os.path.join(self.tmp.name, "config.hjson")

    def tearDown(self):
        rita_feed.ch_rows = self._orig
        self.tmp.cleanup()

    def render(self, prefixes):
        rita_feed.ch_rows = fake_ch(prefixes)
        rita_feed.render_config(TEMPLATE, self.out)
        with open(self.out) as fh:
            return fh.read()

    def test_learned_56s_from_vlan_64s(self):
        text = self.render([
            "2001:db8:2953:bf00::/64", "2001:db8:2953:bf11::/64", "2001:db8:2953:bfc0::/64",
            "2001:db8:299d:2201::/64", "::ffff:192.168.60.0/120",
        ])
        self.assertNotIn(rita_feed.V6_PLACEHOLDER, text)
        self.assertIn('"fd00::/8",\n            "2001:db8:2953:bf00::/56",\n            "2001:db8:299d:2200::/56"\n', text)
        self.assertNotIn("192.168.60", text)

    def test_none_learned_keeps_file_valid(self):
        text = self.render(["::ffff:192.168.50.0/120"])
        self.assertNotIn(rita_feed.V6_PLACEHOLDER, text)
        self.assertIn('"fd00::/8",\n            "2001:db8::/32"\n', text)

    def test_zero_compressed_prefixes(self):
        # ClickHouse prints dictionary keys compressed: /56s whose 4th group starts 00-0f lose digits.
        rita_feed.ch_rows = fake_ch([
            "2001:db8:2953:a11::/64", "2001:db8:2953:a00::/64",   # /56 ...:0a00
            "2001:db8:2954:11::/64", "2001:db8:2954::/64",        # /56 ...:0000
            "2001:db8:2955:bf00::/64",                              # uncompressed
            "2001:db8:2956::/48",                                   # not a VLAN /64: ignored
            "::ffff:192.168.50.0/120", "not-an-ip",
        ])
        self.assertEqual(rita_feed.learned_v6_56s(), [
            "2001:db8:2953:a00::/56", "2001:db8:2954::/56", "2001:db8:2955:bf00::/56",
        ])

    def test_template_without_placeholder_fails(self):
        bad = os.path.join(self.tmp.name, "bad.hjson")
        with open(bad, "w") as fh:
            fh.write('{"internal_subnets": []}')
        rita_feed.ch_rows = fake_ch([])
        with self.assertRaises(SystemExit):
            rita_feed.render_config(bad, self.out)


if __name__ == "__main__":
    unittest.main()
