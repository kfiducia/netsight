"""Devices using DNS servers other than yours: the site settings (dns.resolvers, dns.resolver_iids), the
rendered netsight_dns_resolver function, the `resolver` filter, and the endpoints that list them.

Stdlib only; loads render_site.py and investigator/server.py by path. No network or ClickHouse.
"""
import importlib.util
import os
import tempfile
import textwrap
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


rs = _load("render_site_dns", os.path.join(REPO_ROOT, "scripts", "render_site.py"))
_TMP = tempfile.mkdtemp(prefix="dns-servers-test-")
os.environ["STATIC_DIR"] = _TMP
os.environ["LABELS_FILE"] = os.path.join(_TMP, "labels.json")
server = _load("dns_servers_server", os.path.join(REPO_ROOT, "investigator", "server.py"))

SITE = """
networks = [{ name = "LAN", vlan = 0, ipv4 = "192.168.1.0/24", ipv6_prefix_id = "01" },
            { name = "IOT", vlan = 20, ipv4 = "192.168.20.0/24", router = "192.168.20.254" }]
[[ingest]]
name = "dns"
source = "loki"
parser = "zeek_dns"
[site]
investigator_url = "https://n.example"
[dns]
"""


def load_text(extra=""):
    with tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False) as fh:
        fh.write(textwrap.dedent(SITE) + extra)
    try:
        return rs.load(fh.name)
    finally:
        os.remove(fh.name)


def resolver_fn(s, name="netsight_dns_resolver"):
    line = next(x for x in rs.render_sql(s).splitlines() if f"FUNCTION {name} AS" in x)
    return line.split("-> ", 1)[1].rstrip(";")


ON_SITE = "dictGetOrDefault('netsight.vlan_dict', 'vlan_name', tuple(ip), '') != ''"


class TestSettings(unittest.TestCase):
    def test_default_routers_and_any_listed_address(self):
        fn = resolver_fn(load_text())
        self.assertIn("has([toIPv6('192.168.1.1'), toIPv6('192.168.20.254')], ip)", fn)
        # Nothing configured: no telling a resolver from another device, so no lateral flagging.
        self.assertTrue(fn.endswith(ON_SITE), fn)
        # ...but only listed resolvers/routers are left out as clients (else every device would be).
        listed = resolver_fn(load_text(), "netsight_dns_listed_resolver")
        self.assertEqual(listed, "has([toIPv6('192.168.1.1'), toIPv6('192.168.20.254')], ip)")

    def test_resolvers_turn_on_the_lateral_check(self):
        s = load_text('resolvers = ["192.168.1.53", "2001:db8:0:1::53", "198.51.100.0/30", "2001:db8:5::/64"]\n')
        fn = resolver_fn(s)
        self.assertIn("toIPv6('192.168.1.53')", fn)
        self.assertIn("toIPv6('2001:db8:0:1::53')", fn)
        self.assertIn("isIPAddressInRange(toString(ip), '::ffff:198.51.100.0/126')", fn)  # IPv4 as mapped IPv6
        self.assertIn("isIPAddressInRange(toString(ip), '2001:db8:5::/64')", fn)
        self.assertNotIn(f"OR {ON_SITE}", fn)  # any other address on the networks is no longer a resolver

    def test_iids_match_under_the_site_and_link_local(self):
        s = load_text('resolver_iids = ["0211:22FF:fe33:4455", "021122fffe33aabb"]\n')
        self.assertEqual(s["resolver_iids"], ["021122fffe334455", "021122fffe33aabb"])
        fn = resolver_fn(s)
        self.assertIn("has(CAST(['021122fffe334455', '021122fffe33aabb'], 'Array(String)'), lower(substring(hex(ip), 17, 16)))", fn)
        self.assertIn(f"({ON_SITE} OR isIPAddressInRange(toString(ip), 'fe80::/10'))", fn)
        self.assertNotIn(f"OR {ON_SITE}", fn.split("AND", 1)[0])

    def test_rejects(self):
        for why, extra in {
            "not an address": 'resolvers = ["dns.example"]\n',
            "host bits": 'resolvers = ["192.168.1.5/24"]\n',
            "not a list": 'resolvers = "192.168.1.53"\n',
            "short iid": 'resolver_iids = ["0211:22ff:fe33"]\n',
            "iid not hex": 'resolver_iids = ["0211:22ff:fe33:44zz"]\n',
            "full address as iid": 'resolver_iids = ["2001:db8::211:22ff:fe33:4455"]\n',
            "quote break-out": "resolver_iids = [\"0211:22ff:fe33:4455'\"]\n",
            "trailing newline": 'resolver_iids = ["0211:22ff:fe33:4455\\n"]\n',
            "odd grouping": 'resolver_iids = ["021122ff:fe33:4455"]\n',
            "scoped address": 'resolvers = ["fe80::1%eth0"]\n',
        }.items():
            with self.subTest(why), self.assertRaises(rs.SiteError):
                load_text(extra)


CALLS = []
ROLLUP = []


def fake_ch(sql, params=None, **kw):
    CALLS.append((sql, params or {}))
    if "n AS n__" in sql:
        return [{"value": "198.51.100.7", "label": "public"}]
    if "WITH ROLLUP" in sql:
        return [dict(r) for r in ROLLUP]
    return []


server.ch = fake_ch


class TestResolverFilter(unittest.TestCase):
    def setUp(self):
        CALLS.clear()

    def test_values(self):
        q = server.Q({"f": ["resolver:=:Other", "resolver:!=:2001:DB8::53", "resolver:=:public"]})
        self.assertEqual(q.filters, [("resolver", "=", "other"), ("resolver", "!=", "2001:db8::53"),
                                     ("resolver", "=", "public")])
        for bad in ("resolver:=:google", "resolver:=:1.2.3", "resolver:=:'; DROP", "resolver:=:fe80::1%en0"):
            with self.subTest(bad), self.assertRaises(server.BadRequest):
                server.Q({"f": [bad]})

    def test_on_connections_means_dns_to_that_server(self):
        q = server.Q({"f": ["resolver:=:other"]})
        w = q.where()
        self.assertIn("rport IN (53, 853)", w)
        self.assertIn("netsight_dns_server_kind(toIPv6OrDefault(rip)) IN ('local', 'unlisted', 'public')", w)
        q = server.Q({"f": ["resolver:!=:198.51.100.7"]})
        w = q.where()
        self.assertIn("NOT ((rport IN (53, 853) AND toIPv6OrDefault(rip) = toIPv6({p2:String})))", w)
        self.assertEqual(q.params["p2"], "198.51.100.7")

    def test_dns_rows_carry_the_server_and_filter_on_it(self):
        server.api_dns({"f": ["resolver:=:unlisted", "device:=:02:00:00:00:00:01"]})
        sql, params = CALLS[-1]
        self.assertIn("GROUP BY mac, query, qtype, server_ip", sql)
        self.assertIn("netsight_dns_server_kind(server_ip) = {p2:String}", sql)
        self.assertEqual(params["p2"], "unlisted")

    def test_dns_servers_endpoint(self):
        d = server.api_dns_servers({"f": ["vlan:=:LAN", "port:=:443"]})
        self.assertEqual(set(d), {"lookups", "tls", "ignored"})
        self.assertEqual(d["ignored"], ["port"])
        dns_sql, tls_sql = CALLS[0][0], CALLS[1][0]
        self.assertIn("FROM netsight.dns_raw", dns_sql)
        self.assertIn("WHERE kind__ IN ('local', 'unlisted', 'public')", dns_sql)
        self.assertIn("AND NOT netsight_dns_listed_resolver(client_ip)", dns_sql)  # resolvers' upstreams
        # Classified once per distinct server, outside the per-row aggregation.
        self.assertLess(dns_sql.index("netsight_dns_server_kind"), dns_sql.index("FROM netsight.dns_raw"))
        self.assertIn("FROM netsight.conn", tls_sql)
        self.assertIn("rport = 853", tls_sql)
        self.assertIn("NOT netsight_dns_listed_resolver(toIPv6OrDefault(local_ip))", tls_sql)
        self.assertIn("WHERE kind__ != 'resolver'", tls_sql)
        self.assertNotIn("rport = {", tls_sql)  # the port filter isn't applied to the DoT list

    def test_banner_summary(self):
        global ROLLUP
        ROLLUP = [{"kind": "public", "lookups": 5, "devices": 2, "servers": 1},
                  {"kind": "local", "lookups": 1, "devices": 1, "servers": 1},
                  {"kind": "", "lookups": 6, "devices": 2, "servers": 2}]
        try:
            server._refresh_dns_other()
        finally:
            ROLLUP = []
        s = server._dns_other_cache["summary"]
        self.assertEqual(s["devices"], 2)  # the ROLLUP total, not a sum over kinds
        self.assertEqual(sorted(s["kinds"]), ["local", "public"])
        self.assertIn("WITH ROLLUP", CALLS[-1][0])

    def test_suggest(self):
        vals = server.api_suggest({"key": ["resolver"], "q": [""]})["values"]
        self.assertEqual([v["value"] for v in vals][:5], ["other", "public", "unlisted", "local", "resolver"])
        self.assertEqual(vals[-1], {"value": "198.51.100.7", "label": "public"})
        self.assertNotIn("{resolver}", CALLS[-1][0])


if __name__ == "__main__":
    unittest.main()
