"""Which addresses a user-entered LLM URL may connect to: public ones, and private ones only when the
operator allows them (LLM_ALLOWED_NETS) or configured that URL. Stdlib only; DNS is mocked."""
import importlib.util
import ipaddress
import os
import socket
import unittest
from unittest import mock

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
spec = importlib.util.spec_from_file_location("inv_server_ranges", os.path.join(REPO_ROOT, "investigator", "server.py"))
server = importlib.util.module_from_spec(spec)
spec.loader.exec_module(server)

PUBLIC = "93.184.216.34"


def resolving_to(*addrs):
    infos = [(socket.AF_INET6 if ":" in a else socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, 443)) for a in addrs]
    return mock.patch.object(server.socket, "getaddrinfo", lambda *a, **k: infos)


def nets(*cidrs):
    return [ipaddress.ip_network(c) for c in cidrs]


class RangesTest(unittest.TestCase):
    def setUp(self):
        patches = [mock.patch.object(server, "LLM_BLOCKED_NETS", nets("10.42.0.0/16", "10.43.0.0/16")),
                   mock.patch.object(server, "LLM_ALLOWED_NETS", []),
                   mock.patch.object(server, "NODE_IPS", []),
                   mock.patch.object(server, "LLM_URL", ""),
                   mock.patch.object(server, "LLM_PRESETS", []),
                   mock.patch.object(server, "log", lambda *a: self.logs.append(" ".join(map(str, a))))]
        self.logs = []
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def refused(self, *addrs, url="https://llm.example.com/v1"):
        """Asserts the URL is refused; returns the logged reason (the user only sees a generic message)."""
        self.logs.clear()
        with resolving_to(*addrs):
            with self.assertRaises(server.BadRequest) as cm:
                server.resolve_llm_url(url)
        self.last_error = str(cm.exception)
        return " ".join(self.logs)

    def accepted(self, *addrs, url="https://llm.example.com/v1"):
        with resolving_to(*addrs):
            return server.resolve_llm_url(url)

    def test_public_address_allowed(self):
        leaves_home, addrs = self.accepted(PUBLIC)
        self.assertTrue(leaves_home)
        self.assertEqual(addrs, [PUBLIC])

    def test_rfc1918_refused(self):
        for a in ("10.0.0.5", "172.16.0.5", "172.31.255.254", "192.168.0.10"):
            with self.subTest(a=a):
                self.assertIn("private", self.refused(a))

    def test_cgnat_refused(self):
        for a in ("100.64.0.1", "100.127.255.254"):
            with self.subTest(a=a):
                self.assertIn("private", self.refused(a))

    def test_ula_and_other_non_global_v6_refused(self):
        for a in ("fd00::1", "fc00::1", "2001:db8::1"):
            with self.subTest(a=a):
                self.refused(a)

    def test_loopback_link_local_and_metadata_refused(self):
        for a in ("127.0.0.1", "::1", "169.254.169.254", "fe80::1", "0.0.0.0", "224.0.0.1"):
            with self.subTest(a=a):
                self.refused(a)

    def test_cluster_ranges_refused(self):
        self.assertIn("cluster", self.refused("10.43.0.1"))

    def test_mapped_nat64_6to4_and_teredo_unwrapped(self):
        for a in ("::ffff:10.0.0.5", "::ffff:127.0.0.1", "64:ff9b::a00:5", "64:ff9b::a9fe:a9fe",
                  "2002:a00:5::1", "2002:7f00:1::1"):
            with self.subTest(a=a):
                self.refused(a)
        # A public address mapped into IPv6 is still public.
        self.assertTrue(self.accepted("::ffff:" + PUBLIC)[0])

    def test_any_bad_answer_refuses_the_whole_name(self):
        """DNS rebinding: one public and one private answer is refused, not filtered."""
        self.refused(PUBLIC, "192.168.0.10")

    def test_error_reveals_neither_address_nor_reason(self):
        answers = {}
        for a in ("172.16.0.5", "10.43.0.1", "127.0.0.1"):
            self.refused(a)
            self.assertNotIn(a, self.last_error)
            answers[a] = self.last_error
        self.assertEqual(len(set(answers.values())), 1, "one message for every refusal reason")
        with mock.patch.object(server, "NODE_IPS", [ipaddress.ip_address(PUBLIC)]):
            self.refused(PUBLIC)
            self.assertEqual(self.last_error, answers["127.0.0.1"])

    def test_node_and_cluster_inside_ipv6_forms(self):
        with mock.patch.object(server, "NODE_IPS", [ipaddress.ip_address(PUBLIC)]):
            self.assertIn("node", self.refused("::ffff:" + PUBLIC))
            self.refused("2002:5db8:d822::1")   # 6to4 of the node (the 6to4 range itself isn't public either)
        with mock.patch.object(server, "LLM_PRESETS", [{"label": "lan", "url": "https://llm.example.com/v1", "model": "m"}]):
            # The operator waiver never opens the cluster, in any form.
            self.assertIn("cluster", self.refused("::ffff:10.43.0.1"))
            self.assertIn("cluster", self.refused("2002:a2b:1::1"))   # 6to4 of a cluster IP
            with mock.patch.object(server, "NODE_IPS", [ipaddress.ip_address("10.0.0.2")]):
                self.accepted("::ffff:10.0.0.2")   # the operator's own URL may be on the node

    def test_manifest_sets_node_ip(self):
        with open(os.path.join(REPO_ROOT, "investigator.yaml")) as fh:
            self.assertIn("{name: NODE_IP, valueFrom: {fieldRef: {fieldPath: status.hostIPs}}}", fh.read())

    def test_allow_list_permits_lan_llm(self):
        with mock.patch.object(server, "LLM_ALLOWED_NETS", nets("192.168.0.0/24")):
            leaves_home, addrs = self.accepted("192.168.0.10")
            self.assertFalse(leaves_home)
            self.assertEqual(addrs, ["192.168.0.10"])
            self.refused("192.168.1.10")   # outside the allowed network

    def test_allow_list_never_opens_loopback_metadata_or_cluster(self):
        with mock.patch.object(server, "LLM_ALLOWED_NETS", nets("0.0.0.0/0", "::/0")):
            for a in ("127.0.0.1", "169.254.169.254", "10.43.0.1", "::1"):
                with self.subTest(a=a):
                    self.refused(a)

    def test_node_address_refused_unless_allowed(self):
        with mock.patch.object(server, "LLM_ALLOWED_NETS", nets("10.0.0.0/24")), \
             mock.patch.object(server, "NODE_IPS", [ipaddress.ip_address("10.0.0.2")]):
            self.accepted("10.0.0.5")
            # Allowing the LAN subnet doesn't open the node inside it...
            self.assertIn("node", self.refused("10.0.0.2"))
        # ...only an entry for the node's address alone does.
        with mock.patch.object(server, "LLM_ALLOWED_NETS", nets("10.0.0.0/24", "10.0.0.2/32")), \
             mock.patch.object(server, "NODE_IPS", [ipaddress.ip_address("10.0.0.2")]):
            self.accepted("10.0.0.2")
        with mock.patch.object(server, "NODE_IPS", [ipaddress.ip_address(PUBLIC)]):
            self.assertIn("node", self.refused(PUBLIC))

    def test_operator_urls_may_be_private(self):
        with mock.patch.object(server, "LLM_PRESETS", [{"label": "lan", "url": "http://llm.home.example.com:8000/v1", "model": "m"}]), \
             mock.patch.object(server, "LLM_URL", "http://ollama.home.example.com:11434/v1"):
            self.accepted("192.168.0.10", url="http://llm.home.example.com:8000/v1")
            self.accepted("192.168.0.10", url="http://ollama.home.example.com:11434/v1/")
            # Another port or host on the same name is the user's own choice again.
            self.refused("192.168.0.10", url="http://llm.home.example.com:8001/v1")
            self.refused("192.168.0.10", url="http://other.home.example.com:8000/v1")
            # Operator URLs still never reach loopback or the cluster.
            self.refused("127.0.0.1", url="http://llm.home.example.com:8000/v1")
            self.refused("10.42.0.7", url="http://llm.home.example.com:8000/v1")

    def test_operator_llm_on_the_node(self):
        """The operator's own URL may be on the node, but only on its port: users get no other port."""
        node = [ipaddress.ip_address("192.168.0.2")]
        with mock.patch.object(server, "LLM_URL", "http://node.home.example.com:11434/v1"), \
             mock.patch.object(server, "NODE_IPS", node):
            self.accepted("192.168.0.2", url="http://node.home.example.com:11434/v1")
            self.assertIn("node", self.refused("192.168.0.2", url="https://node.home.example.com:10250/v1"))
            self.assertIn("node", self.refused("192.168.0.2", url="http://node.home.example.com:6443/v1"))
            with mock.patch.object(server, "LLM_ALLOWED_NETS", nets("192.168.0.0/24")):
                self.assertIn("node", self.refused("192.168.0.2", url="http://other.home.example.com:11434/v1"))

    def test_startup_report_separates_dns_failures(self):
        lines = []

        def gai(*a, **k):
            raise socket.gaierror("down")
        with mock.patch.object(server, "_load_settings", lambda: {"alice": {"base_url": "http://llm.example.com/v1"}}), \
             mock.patch.object(server.socket, "getaddrinfo", gai), \
             mock.patch.object(server, "log", lambda *a: lines.append(" ".join(map(str, a)))):
            server.report_refused_saved_urls()
        self.assertTrue(any("couldn't check alice" in line for line in lines))
        self.assertFalse(any("refused now" in line for line in lines))

    def test_odd_v6_forms(self):
        for a in ("fec0::1", "::10.0.0.5", "64:ff9b:1::a9fe:a9fe", "2001::1"):
            with self.subTest(a=a):
                self.refused(a)
        # Local-use NAT64 stays refused even when allowed: its embedded address can't be checked.
        with mock.patch.object(server, "LLM_ALLOWED_NETS", nets("64:ff9b:1::/48")):
            self.refused("64:ff9b:1::a9fe:a9fe")

    def test_mapped_public_leaves_home(self):
        self.assertTrue(self.accepted("::ffff:" + PUBLIC)[0])
        with mock.patch.object(server, "LLM_ALLOWED_NETS", nets("10.0.0.0/24")):
            self.assertFalse(self.accepted("::ffff:10.0.0.5")[0])

    def test_startup_report_names_refused_saved_urls(self):
        saved = {"alice": {"base_url": "http://lan-llm.example.com/v1", "api_key": "sk-secret"},
                 "bob": {"base_url": "https://api.example.com/v1"}, "carol": {}}
        lines = []
        answers = {"lan-llm.example.com": "192.168.0.10", "api.example.com": PUBLIC}

        def gai(host, *a, **k):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (answers[host], 80))]
        with mock.patch.object(server, "_load_settings", lambda: saved), \
             mock.patch.object(server.socket, "getaddrinfo", gai), \
             mock.patch.object(server, "log", lambda *a: lines.append(" ".join(map(str, a)))):
            server.report_refused_saved_urls()
        notes = [line for line in lines if line.startswith("NOTE")]
        self.assertEqual(len(notes), 1)
        self.assertIn("alice", notes[0])
        self.assertNotIn("sk-secret", "".join(lines))

    def test_settings_save_refuses_private_url(self):
        with resolving_to("192.168.0.10"), mock.patch.object(server, "_save_settings", lambda d: None), \
             mock.patch.object(server, "_load_settings", lambda: {}):
            with self.assertRaises(server.BadRequest):
                server.api_settings_save("alice", {"base_url": "http://llm.example.com/v1", "model": "m"})

    def test_call_time_recheck_catches_rebinding(self):
        """Saved while public, resolves private at call time: _pinned_post refuses before connecting."""
        with resolving_to("192.168.0.10"), mock.patch.object(server.socket, "create_connection",
                                                              side_effect=AssertionError("connected")):
            with self.assertRaises(server.BadRequest):
                server._pinned_post("http://llm.example.com/v1/chat/completions", b"{}", {}, 5)


class EnvTest(unittest.TestCase):
    def test_env_parsing(self):
        import subprocess
        import sys
        import tempfile
        env = dict(os.environ, LLM_ALLOWED_NETS="192.168.0.0/24, fd00::/8", NODE_IP="10.0.0.2,fd00::2",
                   STATIC_DIR=tempfile.mkdtemp())
        out = subprocess.run([sys.executable, "-c",
                              "import importlib.util as u;s=u.spec_from_file_location('m',%r);"
                              "m=u.module_from_spec(s);s.loader.exec_module(m);"
                              "print([str(n) for n in m.LLM_ALLOWED_NETS], [str(a) for a in m.NODE_IPS])"
                              % os.path.join(REPO_ROOT, "investigator", "server.py")],
                             env=env, capture_output=True, text=True, check=True).stdout
        self.assertIn("['192.168.0.0/24', 'fd00::/8'] ['10.0.0.2', 'fd00::2']", out)

    def test_bad_env_entries_are_skipped_not_fatal(self):
        import subprocess
        import sys
        import tempfile
        env = dict(os.environ, LLM_ALLOWED_NETS="192.168.0.5/24,nonsense", NODE_IP="bogus,10.0.0.2",
                   STATIC_DIR=tempfile.mkdtemp())
        out = subprocess.run([sys.executable, "-c",
                              "import importlib.util as u;s=u.spec_from_file_location('m',%r);"
                              "m=u.module_from_spec(s);s.loader.exec_module(m);"
                              "print([str(n) for n in m.LLM_ALLOWED_NETS], [str(a) for a in m.NODE_IPS], len(m._BAD_ENV))"
                              % os.path.join(REPO_ROOT, "investigator", "server.py")],
                             env=env, capture_output=True, text=True, check=True).stdout
        # nonsense, bogus, and the host bits in 192.168.0.5/24 (read as the whole /24, and said so)
        self.assertIn("['192.168.0.0/24'] ['10.0.0.2'] 3", out)


if __name__ == "__main__":
    unittest.main()
