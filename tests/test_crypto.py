"""Zeek TLS / SSH / x509 parsers, their ingest wiring, the schema's grading functions and the Crypto
dashboard. Stdlib only; no ClickHouse (the grading functions are checked for shape, and run for real by the
demo-data steps in the README). Every address and name here is made up."""
import importlib.util
import json
import os
import re
import sys
import tempfile
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO_ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dns_parsers as dp  # noqa: E402
from test_ingest import Captured, ingest  # noqa: E402

SSL = {"ts": 1796694315.29, "uid": "CAbc123", "id.orig_h": "192.168.1.21", "id.orig_p": 51888,
       "id.resp_h": "198.51.100.7", "id.resp_p": 443, "version": "TLSv12",
       "cipher": "TLS_RSA_WITH_AES_128_CBC_SHA", "curve": "", "server_name": "API.Example.com.",
       "resumed": False, "established": True, "ssl_history": "CsxknGIi", "cert_chain_fps": ["ab12", "cd34"],
       "id.orig_h_mac": "02:00:00:00:00:21", "id.orig_h_host": "laptop"}
SSH = {"ts": 1796694316.0, "uid": "CSsh1", "id.orig_h": "192.168.1.21", "id.orig_p": 50000,
       "id.resp_h": "192.168.20.15", "id.resp_p": 22, "version": 2, "auth_success": True,
       "client": "SSH-2.0-OpenSSH_10.0", "server": "SSH-2.0-dropbear_2014.63", "kex_alg": "diffie-hellman-group14-sha1",
       "cipher_alg": "aes128-cbc", "mac_alg": "hmac-sha1", "compression_alg": "none", "host_key_alg": "ssh-rsa"}
X509 = {"ts": 1796694315.3, "fingerprint": "ab12", "certificate.version": 3, "certificate.serial": "01",
        "certificate.subject": "CN=api.example.com", "certificate.issuer": "CN=Example CA",
        "certificate.not_valid_before": 1767225600.0, "certificate.not_valid_after": 1798761600.0,
        "certificate.key_alg": "rsaEncryption", "certificate.sig_alg": "sha1WithRSAEncryption",
        "certificate.key_type": "rsa", "certificate.key_length": 1024, "certificate.exponent": "65537",
        "san.dns": ["api.example.com"], "basic_constraints.ca": False, "host_cert": True, "client_cert": False}


class TestParsers(unittest.TestCase):
    def test_ssl(self):
        [r] = dp.ZeekSSL("zeek_ssl").feed(json.dumps(SSL))
        self.assertEqual(r["ts"], "2026-12-08 01:45:15.289")   # ms truncated, as ZeekDNS
        self.assertEqual((r["client_ip"], r["client_mac"], r["client_host"]), ("::ffff:192.168.1.21", "02:00:00:00:00:21", "laptop"))
        self.assertEqual((r["server_ip"], r["server_port"]), ("::ffff:198.51.100.7", 443))
        self.assertEqual((r["version"], r["cipher"], r["curve"]), ("TLSv12", "TLS_RSA_WITH_AES_128_CBC_SHA", ""))
        self.assertEqual(r["server_name"], "api.example.com")
        self.assertEqual(r["cert_fp"], "ab12")   # the leaf
        self.assertEqual((r["ja3"], r["ja4"]), ("", ""))
        self.assertTrue(r["established"])
        self.assertEqual(r["sensor"], "zeek_ssl")

    def test_ssl_without_server_reply(self):
        [r] = dp.ZeekSSL("s").feed(json.dumps({"ts": 1796694315, "uid": "C1", "id.orig_h": "2001:db8::5",
                                               "id.orig_p": 1, "id.resp_h": "2001:db8::1", "id.resp_p": 443,
                                               "established": False, "ssl_history": "C"}))
        self.assertEqual((r["version"], r["cipher"], r["cert_fp"], r["client_mac"]), ("", "", "", ""))
        self.assertEqual(r["client_ip"], "2001:db8::5")

    def test_ssl_ja4_kept(self):
        [r] = dp.ZeekSSL("s").feed(json.dumps(dict(SSL, ja4="t13d1516h2_8daaf6152771_b186095e22b6")))
        self.assertEqual(r["ja4"], "t13d1516h2_8daaf6152771_b186095e22b6")

    def test_ssh(self):
        [r] = dp.ZeekSSH("zeek_ssh").feed(json.dumps(SSH))
        self.assertEqual((r["version"], r["kex_alg"], r["host_key_alg"], r["auth_success"]),
                         (2, "diffie-hellman-group14-sha1", "ssh-rsa", 1))
        self.assertEqual(r["client_mac"], "")      # no enrichment: filled from ip_device on insert
        [r] = dp.ZeekSSH("s").feed(json.dumps({k: v for k, v in SSH.items() if k != "auth_success"}))
        self.assertEqual(r["auth_success"], -1)

    def test_x509(self):
        [r] = dp.ZeekX509("zeek_x509").feed(json.dumps(X509))
        self.assertEqual((r["fingerprint"], r["key_type"], r["key_length"], r["sig_alg"]),
                         ("ab12", "rsa", 1024, "sha1WithRSAEncryption"))
        self.assertEqual((r["not_before"], r["not_after"]), ("2026-01-01 00:00:00", "2027-01-01 00:00:00"))
        self.assertEqual(r["san_dns"], ["api.example.com"])
        self.assertFalse(r["is_ca"])

    def test_bad_lines_raise_or_skip(self):
        self.assertEqual(dp.ZeekSSL("s").feed(json.dumps({"ts": 1})), [])      # no uid
        self.assertEqual(dp.ZeekX509("s").feed(json.dumps({"ts": 1})), [])     # no fingerprint
        with self.assertRaises(ValueError):                                     # the source logs and skips it
            dp.ZeekSSL("s").feed(json.dumps(dict(SSL, **{"id.resp_p": 70000})))
        with self.assertRaises(ValueError):
            dp.ZeekSSH("s").feed(json.dumps(dict(SSH, ts=0)))


class TestOtherProtocolParsers(unittest.TestCase):
    """SMB / Kerberos / NTLM / RDP / SNMP lines -> proto_crypto_raw rows, never carrying names or secrets."""
    BASE = {"ts": 1796694315.0, "uid": "CP1", "id.orig_h": "192.168.1.21", "id.orig_p": 50000,
            "id.resp_h": "192.168.1.10", "id.resp_p": 445, "id.orig_h_mac": "02:00:00:00:00:21"}

    def row(self, parser, **extra):
        [r] = parser("s").feed(json.dumps(dict(self.BASE, **extra)))
        return r

    def test_smb(self):
        r = self.row(dp.ZeekSMB, dialect="3.1.1", encrypted=True, signed=True, start=1796694300.0)
        self.assertEqual((r["protocol"], r["version"], r["algo"], r["detail"]), ("smb", "3.1.1", "encrypted", "signed"))
        r = self.row(dp.ZeekSMB, dialect="SMB1")
        self.assertEqual((r["version"], r["algo"], r["detail"]), ("SMB1", "plaintext", "unsigned"))

    def test_kerberos_ntlm_rdp_snmp_drop_names_and_secrets(self):
        r = self.row(dp.ZeekKerberos, request_type="TGS", cipher="rc4-hmac", success=True, client="alice/EXAMPLE")
        self.assertEqual((r["protocol"], r["version"], r["algo"], r["ok"]), ("kerberos", "TGS", "rc4-hmac", 1))
        r2 = self.row(dp.ZeekNTLM, success=False, username="alice", hostname="laptop", domainname="EXAMPLE")
        self.assertEqual((r2["protocol"], r2["ok"]), ("ntlm", 0))
        r3 = self.row(dp.ZeekRDP, security_protocol="RDP", encryption_method="128bit", result="Success", cookie="alice")
        self.assertEqual((r3["version"], r3["algo"], r3["ok"]), ("RDP", "128bit", 1))
        r4 = self.row(dp.ZeekSNMP, version="2c", community="s3cr3t")
        self.assertEqual(r4["version"], "2c")
        for r in (r, r2, r3, r4):
            text = json.dumps(r)
            for secret in ("alice", "laptop", "EXAMPLE", "s3cr3t"):
                self.assertNotIn(secret, text)

    def test_tls_transport(self):
        [r] = dp.ZeekSSL("s").feed(json.dumps(dict(SSL, transport="udp")))
        self.assertEqual(r["transport"], "udp")
        [r] = dp.ZeekSSL("s").feed(json.dumps(SSL))
        self.assertEqual(r["transport"], "")

    def test_rows_fit_the_table(self):
        with open(os.path.join(REPO_ROOT, "schema.sql")) as fh:
            schema = fh.read()
        block = re.search(r"CREATE TABLE IF NOT EXISTS netsight\.proto_crypto_raw\s*\((.*?)\)\s*ENGINE", schema, re.S)
        cols = {ln.split()[0] for ln in block.group(1).splitlines() if ln.strip()}
        for p in (dp.ZeekSMB, dp.ZeekKerberos, dp.ZeekNTLM, dp.ZeekRDP, dp.ZeekSNMP):
            self.assertEqual(set(self.row(p)) - cols, set(), p.__name__)
        self.assertIn("ADD COLUMN IF NOT EXISTS transport", schema)


class TestIngestWiring(Captured):
    def test_config_and_tables(self):
        cfg = ingest.load_config({"NETSIGHT_INGEST": json.dumps([
            {"name": n, "source": "loki", "parser": n} for n in ("zeek_ssl", "zeek_ssh", "zeek_x509")])})
        cfg += ingest.load_config({"NETSIGHT_INGEST": json.dumps([
            {"name": n, "source": "loki", "parser": n} for n in ("zeek_smb", "zeek_kerberos", "zeek_ntlm", "zeek_rdp", "zeek_snmp")])})
        for c in cfg:
            table = dp.PARSERS[c["parser"]].table
            self.assertIn(table, ingest.TABLES)
            self.assertIn(table, ingest.CURSORS)
            self.assertIn(table, ingest.EXACT_TABLES)

    def test_blank_macs_are_filled_known_ones_kept(self):
        p = dp.ZeekSSL("s")
        rows = p.feed(json.dumps(SSL)) + p.feed(json.dumps(dict(SSL, uid="C2", **{"id.orig_h_mac": ""})))
        ingest.insert(p, rows)
        [(table, sent)] = self.inserts
        self.assertEqual(table, "netsight.tls_raw")
        self.assertEqual([r["client_mac"] for r in sent], ["02:00:00:00:00:21", "aa:aa:aa:aa:aa:aa"])

    def test_file_source_does_not_restore_the_cursor_row(self):
        """tls_1d counts at insert, so a restart must not insert the newest stored row again."""
        self.cursor_ms = 1796694315290
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "ssl.log")
            with open(path, "w") as fh:
                fh.write(json.dumps(SSL) + "\n" + json.dumps(dict(SSL, uid="C2", ts=1796694316.0)) + "\n")
            src = ingest.SOURCES["file"]({"name": "zeek_ssl", "source": "file", "parser": "zeek_ssl", "path": path})
            src.step()
        self.assertEqual([r["uid"] for _, rows in self.inserts for r in rows], ["C2"])


class TestSchemaAndDashboard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(REPO_ROOT, "schema.sql")) as fh:
            cls.schema = fh.read()
        spec = importlib.util.spec_from_file_location("crypto_build", os.path.join(REPO_ROOT, "dashboards", "build.py"))
        cls.build = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.build)

    def test_parsers_insert_into_schema_columns(self):
        """Every key a parser writes is a column (ingest skips unknown fields, so a typo would vanish)."""
        for table, parser, line in (("tls_raw", dp.ZeekSSL, SSL), ("ssh_raw", dp.ZeekSSH, SSH), ("x509_raw", dp.ZeekX509, X509)):
            block = re.search(r"CREATE TABLE IF NOT EXISTS netsight\.%s\s*\((.*?)\)\s*ENGINE" % table, self.schema, re.S)
            cols = {ln.split()[0] for ln in block.group(1).splitlines() if ln.strip()}
            [row] = parser("s").feed(json.dumps(line))
            self.assertEqual(set(row) - cols, set(), table)

    def test_grading_functions_defined(self):
        for fn in ("netsight_tls_issue", "netsight_tls_risk", "netsight_tls_pq", "netsight_ssh_issue",
                   "netsight_ssh_risk", "netsight_ssh_pq", "netsight_cert_issue", "netsight_tls_kx",
                   "netsight_tls_kx_risk", "netsight_tls_kx_issue"):
            self.assertIn(f"CREATE OR REPLACE FUNCTION {fn} AS", self.schema)

    def test_key_exchange_without_a_group_is_named(self):
        """RSA key transport and DHE log no curve: the label comes from the suite, and RSA/static DH are weak."""
        kx = self.schema[self.schema.index("FUNCTION netsight_tls_kx AS"):]
        kx = kx[:kx.index(";")]
        for label in ("'RSA key transport'", "'DHE (finite field)'", "'static DH'", "'resumed session'"):
            self.assertIn(label, kx)
        self.assertLess(kx.index("TLS_RSA_"), kx.index("resumed,"))   # a resumed RSA session is still RSA
        nofs = self.schema[self.schema.index("FUNCTION netsight_tls_no_fs AS"):].split(";")[0]
        rx = re.compile(re.search(r"match\(cipher, '([^']+)'\)", nofs).group(1))
        for suite in ("TLS_RSA_WITH_AES_128_CBC_SHA", "TLS_DH_RSA_WITH_AES_128_GCM_SHA256",
                      "TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_RSA_PSK_WITH_AES_128_GCM_SHA256"):
            self.assertTrue(rx.search(suite), suite)
        for suite in ("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
                      "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256", "TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256"):
            self.assertFalse(rx.search(suite), suite)
        risk = self.schema[self.schema.index("FUNCTION netsight_tls_kx_risk AS"):].split(";")[0]
        self.assertIn("'no forward secrecy'", risk)

    def test_crypto_dashboard(self):
        panels = self.build.crypto_panels
        self.assertTrue(any(p["title"] == "Devices using old crypto (TLS)" for p in panels))
        for p in panels:   # every query reads a table that exists, and nothing site-specific is baked in
            for t in p.get("targets", []):
                for table in re.findall(r"netsight\.(\w+)", t["rawSql"]):
                    if table not in ("mac_name", "ip_device"):
                        self.assertIn(f"netsight.{table}", self.schema, p["title"])
        # Panels don't overlap.
        cells = set()
        for p in panels:
            g = p["gridPos"]
            mine = {(x, y) for x in range(g["x"], g["x"] + g["w"]) for y in range(g["y"], g["y"] + g["h"])}
            self.assertFalse(cells & mine, p["title"])
            cells |= mine


if __name__ == "__main__":
    unittest.main()


class TestInvestigatorCryptoTab(unittest.TestCase):
    """GET /api/crypto (the Investigator's Crypto tab) with ClickHouse stubbed: which filters apply to the
    TLS/SSH tables, and that every section comes back."""

    @classmethod
    def setUpClass(cls):
        tmp = tempfile.mkdtemp(prefix="crypto-tab-test-")
        os.environ.setdefault("STATIC_DIR", tmp)
        os.environ.setdefault("LABELS_FILE", os.path.join(tmp, "labels.json"))
        spec = importlib.util.spec_from_file_location("crypto_tab_server", os.path.join(REPO_ROOT, "investigator", "server.py"))
        cls.server = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.server)
        cls.calls = []
        cls.server.ch = lambda sql, params=None, **kw: cls.calls.append((sql, params or {})) or []

    def setUp(self):
        self.calls.clear()

    def test_sections_and_filters(self):
        d = self.server.api_crypto({"f": ["device:=:02:00:00:00:00:21", "domain:=:example.com", "port:=:443",
                                          "asn:=:64500", "lip:!=:192.168.1.21"]})
        self.assertEqual(set(d), {"summary", "bucket", "versions", "scorecard", "devices", "servers", "own", "ciphers",
                                  "kx", "nonpq_devices", "nonpq_servers", "ssh", "certs", "plaintext", "other",
                                  "ignored", "ignored_ssh"})
        self.assertEqual(d["ignored"], ["asn"])          # not a TLS/SSH column; reported, not silently dropped
        self.assertEqual(d["ignored_ssh"], ["asn", "domain"])   # SSH has no SNI name
        tls_sql, params = self.calls[0]
        self.assertIn("FROM netsight.tls_raw", tls_sql)
        self.assertIn("client_mac = {", tls_sql)
        self.assertIn("endsWith(server_name, {", tls_sql)   # domain = the SNI name or a subdomain of it
        self.assertIn("server_port = {", tls_sql)
        self.assertIn("NOT (replaceOne(toString(client_ip)", tls_sql)
        self.assertIn(".example.com", params.values())
        ssh_sql = self.calls[1][0]
        self.assertIn("FROM netsight.ssh_raw", ssh_sql)
        self.assertNotIn("server_name", ssh_sql)            # SSH has no SNI: the name filters don't apply there
        plain_sql = next(s for s, _ in self.calls if "FROM netsight.conn" in s)
        self.assertIn("FROM netsight.conn", plain_sql)
        self.assertIn("has([toUInt16(21)", plain_sql)

    def test_same_key_values_are_ored(self):
        """Two device chips = either device, as on every other tab; two != chips exclude both."""
        self.server.api_crypto({"f": ["device:=:02:00:00:00:00:01", "device:=:02:00:00:00:00:02",
                                       "vlan:!=:IoT", "vlan:!=:Guest"]})
        sql = self.calls[0][0]
        self.assertRegex(sql, r"\(client_mac = \{p\d+:String\} OR client_mac = \{p\d+:String\}\)")
        self.assertIn("NOT ((vlan = ", sql)

    def test_scorecard_lists_every_check(self):
        sql = self.server.scorecard_sql(self.server.TLS_CHECKS, "client_mac", "netsight.tls_raw", "1")
        self.assertEqual(sql.count("countIf("), len(self.server.TLS_CHECKS))
        self.assertIn("ARRAY JOIN xs AS x", sql)     # one row per check, zero counts included

    def test_non_pq_tables_say_who_lacks_it(self):
        self.server.api_crypto({})
        dev = next(s for s, _ in self.calls if "AS to_pq_servers__" in s)
        self.assertIn("'device'", dev)            # classical even to servers that do PQ with others
        srv = next(s for s, _ in self.calls if "AS pq_capable_devices__" in s)
        self.assertIn("'server'", srv)            # its clients do PQ elsewhere

    def test_pq_reference_sets_ignore_the_page_filters(self):
        """Filtered to one device, 'do other devices get PQ from these servers' must still see other devices."""
        self.server.api_crypto({"f": ["device:=:02:00:00:00:00:21"]})
        dev = next(s for s, _ in self.calls if "AS to_pq_servers__" in s)
        ref = dev[dev.index("IN (SELECT"):]
        ref = ref[:ref.index("netsight_tls_pq(curve))")]      # the whole reference subquery
        self.assertNotIn("client_mac = {", ref)
        self.assertIn("netsight_tls_pq(curve", dev)

    def test_bad_port_is_refused(self):
        with self.assertRaises(self.server.BadRequest):
            self.server.api_crypto({"f": ["port:=:https"]})

    def test_route_and_ask_tool(self):
        self.assertIs(self.server.ROUTES["/api/crypto"], self.server.api_crypto)
        self.assertIn("crypto", self.server.ASK_TOOLS)

    def test_quantum_tab(self):
        """The Quantum tab: wired (route, tab button, view, Ask context), every section returned, TLS and SSH both
        read, and its post-quantum reference set ignores the page filters like the Crypto tab's."""
        self.assertIs(self.server.ROUTES["/api/quantum"], self.server.api_quantum)
        self.assertIn("quantum", self.server.ASK_VIEW_TABS)
        with open(os.path.join(REPO_ROOT, "investigator", "index.html")) as f:
            self.assertIn('data-t="quantum"', f.read())
        with open(os.path.join(REPO_ROOT, "investigator", "app.js")) as f:
            self.assertIn("quantum: viewQuantum", f.read())
        d = self.server.api_quantum({"f": ["device:=:02:00:00:00:00:21"]})
        self.assertEqual(set(d), {"summary", "bucket", "trend", "devices", "servers", "ssh_servers", "connections",
                                  "ignored", "ignored_ssh"})
        sqls = [s for s, _ in self.calls]
        self.assertTrue(any("FROM netsight.ssh_raw" in s for s in sqls))
        conn = next(s for s in sqls if "AS offers_pq__" in s and "tls_raw" in s)
        ref = conn[conn.index("IN (SELECT"):]
        ref = ref[:ref.index("netsight_tls_pq(curve))")]
        self.assertNotIn("client_mac = {", ref)          # other devices still count as post-quantum evidence
        self.assertIn("client_mac = {", conn)              # but the rows themselves are filtered


class TestLokiLag(Captured):
    def test_lag_option(self):
        src = ingest.SOURCES["loki"]({"name": "zeek_ssl", "source": "loki", "parser": "zeek_ssl", "lag": 900})
        self.assertEqual(src.lag, 900)
        self.assertEqual(ingest.SOURCES["loki"]({"name": "x", "source": "loki", "parser": "zeek_ssl"}).lag, ingest.LAG_S)
        ingest.validate([{"name": "a", "source": "loki", "parser": "zeek_ssl", "lag": 900}])
        for bad in (0, -5, True, "900", 10 ** 6):
            with self.subTest(bad), self.assertRaises(ValueError):
                ingest.validate([{"name": "a", "source": "loki", "parser": "zeek_ssl", "lag": bad}])
        with self.assertRaises(ValueError):   # only Loki sources read behind
            ingest.validate([{"name": "a", "source": "file", "parser": "zeek_ssl", "path": "/x", "lag": 60}])

    def test_reads_only_up_to_now_minus_lag(self):
        import time as _t
        src = ingest.SOURCES["loki"]({"name": "zeek_ssl", "source": "loki", "parser": "zeek_ssl", "lag": 900})
        src.pos = _t.time() - 1000
        seen = []
        src.pull = lambda start, end: (seen.append((start, end)), ([], end, False))[1]
        src.step()
        self.assertLess(seen[0][1], _t.time() - 899)


class TestScorecardsAgree(unittest.TestCase):
    def test_grafana_and_investigator_use_the_same_checks(self):
        tmp = tempfile.mkdtemp(prefix="crypto-score-test-")
        os.environ.setdefault("STATIC_DIR", tmp)
        os.environ.setdefault("LABELS_FILE", os.path.join(tmp, "labels.json"))
        load = lambda name, path: (lambda s: (s.loader.exec_module(m := importlib.util.module_from_spec(s)), m)[1])(  # noqa: E731
            importlib.util.spec_from_file_location(name, os.path.join(REPO_ROOT, *path)))
        server, build = load("score_server", ("investigator", "server.py")), load("score_build", ("dashboards", "build.py"))
        for name in ("TLS_CHECKS", "CERT_CHECKS", "SSH_CHECKS", "OTHER_CHECKS"):
            self.assertEqual(getattr(server, name), getattr(build, name), name)
        with open(os.path.join(REPO_ROOT, "schema.sql")) as fh:
            schema = fh.read()
        for _, _, cond, _ in server.TLS_CHECKS + server.SSH_CHECKS:   # every helper they call exists
            for fn in re.findall(r"netsight_\w+", cond):
                self.assertIn(f"CREATE OR REPLACE FUNCTION {fn} AS", schema)
