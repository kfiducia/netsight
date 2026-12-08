"""Network display names: saving, validation, the file, and display names in filters and suggestions.

Stdlib only; loads investigator/server.py by path like test_labels.py. No network or ClickHouse.
"""
import importlib.util
import json
import os
import tempfile
import time
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SERVER_PATH = os.path.join(REPO_ROOT, "investigator", "server.py")

_TMP = tempfile.mkdtemp(prefix="vlan-names-test-")
os.environ["STATIC_DIR"] = _TMP
os.environ["LABELS_FILE"] = os.path.join(_TMP, "labels.json")
os.environ.pop("VLAN_NAMES_FILE", None)
spec = importlib.util.spec_from_file_location("vlan_names_server", SERVER_PATH)
server = importlib.util.module_from_spec(spec)
spec.loader.exec_module(server)
# The site's networks as site_networks() would read them from ClickHouse.
NETS = [{"name": "LAN", "vlan": 0, "prefixes": ["192.168.1.0/24"]},
        {"name": "GUEST_NET", "vlan": 30, "prefixes": ["192.168.30.0/24", "IPv6 ID 1e"]}]
STORED = [{"vlan": "LAN"}, {"vlan": "GUEST_NET"}, {"vlan": "OLDNET"}]
CH_DOWN = []


def fake_ch(sql, params=None, **kw):
    if CH_DOWN:
        raise server.BadRequest("query failed")
    if "flows_1h" in sql:
        return [{"net": "192.168.99.0/24", "flows": 3}]
    return [dict(r) for r in (STORED if "device_1d" in sql else NETS)]


server.ch = fake_ch


def save(name, display, user="alice"):
    return server.api_vlans_save(user, {"name": name, "display": display})


class TestVlanNames(unittest.TestCase):
    def setUp(self):
        if os.path.exists(server.VLAN_NAMES_FILE):
            os.remove(server.VLAN_NAMES_FILE)
        server.LABEL_EDITORS = set()
        CH_DOWN.clear()

    def test_file_sits_next_to_labels(self):
        self.assertEqual(server.VLAN_NAMES_FILE, os.path.join(_TMP, "vlan_names.json"))

    def test_save_list_and_clear(self):
        self.assertEqual(save("GUEST_NET", "  Guest Wi-Fi ")["names"], {"GUEST_NET": "Guest Wi-Fi"})
        nets = server.api_vlans_get("alice", {})["networks"]
        self.assertEqual([(n["name"], n["display"]) for n in nets], [("LAN", ""), ("GUEST_NET", "Guest Wi-Fi")])
        self.assertEqual(oct(os.stat(server.VLAN_NAMES_FILE).st_mode & 0o777), "0o600")
        self.assertEqual(save("GUEST_NET", "")["names"], {})
        save("LAN", "Home")
        self.assertEqual(save("LAN", "LAN")["names"], {})  # renamed back to itself = no rename

    def test_rejects_duplicates_and_bad_names(self):
        save("GUEST_NET", "Guest")
        for name, display in (("LAN", "guest"), ("LAN", "GUEST_NET"), ("LAN", "oldnet"), ("LAN", "x" * 41), ("LAN", "a\nb"),
                              ("LAN", "Kids — Wi-Fi"), ("", "x")):
            with self.subTest(display=display), self.assertRaises(server.BadRequest):
                save(name, display)

    def test_refuses_when_clickhouse_is_down_but_clearing_works(self):
        save("LAN", "Home")
        CH_DOWN.append(1)
        with self.assertRaises(server.BadRequest):
            save("GUEST_NET", "LAN")
        self.assertEqual(save("LAN", "")["names"], {})

    def test_home_domain_filter_takes_display_name(self):
        save("GUEST_NET", "Guest Wi-Fi")
        self.assertEqual(server.Q({"f": ["domain:=:home/guest wi-fi"]}).filters, [("domain", "=", "home/GUEST_NET")])

    def test_editors_only(self):
        server.LABEL_EDITORS = {"alice"}
        with self.assertRaises(server.BadRequest):
            save("LAN", "Home", user="guest")

    def test_renamed_network_gone_from_site_stays_listed(self):
        with open(server.VLAN_NAMES_FILE, "w") as fh:
            json.dump({"names": {"OLDNET": "Old", "bad": 3}}, fh)
        nets = server.api_vlans_get("alice", {})["networks"]
        self.assertEqual([(n["name"], n.get("gone", False)) for n in nets], [("LAN", False), ("GUEST_NET", False), ("OLDNET", True)])

    def test_bad_file_is_ignored(self):
        with open(server.VLAN_NAMES_FILE, "w") as fh:
            fh.write("{nope")
        self.assertEqual(server.load_vlan_names(), {})
        self.assertEqual(save("LAN", "Home")["names"], {"LAN": "Home"})

    def test_filter_takes_display_name(self):
        save("GUEST_NET", "Guest Wi-Fi")
        q = server.Q({"f": ["vlan:=:guest wi-fi", "vlan:!=:LAN"]})
        self.assertEqual(q.filters, [("vlan", "=", "GUEST_NET"), ("vlan", "!=", "LAN")])

    def test_suggest_matches_either_name(self):
        save("GUEST_NET", "Guest Wi-Fi")
        vals = server.api_suggest({"key": ["vlan"], "q": ["wi-fi"]})["values"]
        self.assertEqual(vals, [{"value": "GUEST_NET", "label": "Guest Wi-Fi"}])
        server._unlisted_cache.update(at=time.time(), rows=[])
        self.assertEqual(len(server.api_suggest({"key": ["vlan"], "q": [""]})["values"]), 2)

    def test_unlisted_networks_cached_and_never_raises(self):
        server._unlisted_cache.update(at=0, rows=[], busy=False)
        CH_DOWN.append(1)
        self.assertEqual(server.unlisted_networks(block=True), [])
        CH_DOWN.clear()
        self.assertEqual(server.unlisted_networks(block=True), [])  # cached for 10 minutes
        server._unlisted_cache.update(at=0)
        self.assertEqual(server.unlisted_networks(), [])  # stale: answers from the cache, refreshes behind
        for _ in range(100):
            if not server._unlisted_cache["busy"]:
                break
            time.sleep(0.01)
        self.assertEqual(server.unlisted_networks(), [{"net": "192.168.99.0/24", "flows": 3}])
        sugg = server.api_suggest({"key": ["vlan"], "q": ["99"]})["values"]
        self.assertEqual(sugg, [{"value": "unlisted 192.168.99.0/24", "label": ""}])

    def test_fact_sheet_uses_display_name(self):
        save("GUEST_NET", "Guest Wi-Fi")
        self.assertEqual(server.vlan_display("GUEST_NET"), "Guest Wi-Fi")
        self.assertEqual(server.vlan_display("LAN"), "LAN")


if __name__ == "__main__":
    unittest.main()
