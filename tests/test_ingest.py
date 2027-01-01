"""Ingest parsers and sources. Stdlib only; no network, Loki or ClickHouse (inserts are captured).

The Zeek/net-hostmap parsers are held to golden rows produced by the old loki2ch.py
(tests/fixtures/loki2ch_golden.json), so the live pipeline's rows don't change.
"""
import base64
import importlib.util
import ipaddress
import json
import os
import re
import struct
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import unittest
from datetime import datetime, timezone
from email.message import Message
from unittest import mock

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO_ROOT)  # ingest.py imports dns_parsers by name, as on the pod
import dns_parsers as dp  # noqa: E402

spec = importlib.util.spec_from_file_location("ingest", os.path.join(REPO_ROOT, "ingest.py"))
ingest = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ingest)

with open(os.path.join(REPO_ROOT, "tests", "fixtures", "loki2ch_golden.json")) as _fh:
    GOLDEN = json.load(_fh)


def feed_all(parser, lines):
    rows = [r for line in lines for r in parser.feed(line)]
    return rows + parser.flush()


class TestZeekGolden(unittest.TestCase):
    def test_dns_rows_match_loki2ch(self):
        p = dp.ZeekDNS("netsight_dns")
        for line, want in GOLDEN["dns"]:
            got = p.feed(line)
            self.assertEqual(got[0] if got else None, want)

    def test_hostmap_rows_match_loki2ch(self):
        p = dp.NetHostmap("netsight_hostmap")
        for line, want in GOLDEN["hostmap"]:
            got = p.feed(line)
            self.assertEqual(got[0] if got else None, want)


def dns_response(qname, qtype, rcode=0, answers=()):
    """Minimal wire-format response: question + answers, CNAMEs pointing at the question name."""
    def name(n):
        return b"".join(bytes([len(p)]) + p.encode() for p in n.split(".")) + b"\0"
    msg = struct.pack("!HHHHHH", 7, 0x8180 | rcode, 1, len(answers), 0, 0) + name(qname) + struct.pack("!HH", qtype, 1)
    for rtype, value in answers:
        if rtype == 5:
            rdata = name(value)
        else:
            rdata = ipaddress.ip_address(value).packed
        msg += b"\xc0\x0c" + struct.pack("!HHIH", rtype, 1, 60, len(rdata)) + rdata
    return base64.b64encode(msg).decode()


class TestAdGuard(unittest.TestCase):
    def line(self, **kw):
        d = {"T": "2026-12-06T19:30:16.123456789-05:00", "QH": "www.example.org", "QT": "A", "QC": "IN",
             "CP": "", "IP": "192.168.1.5", "Answer": dns_response("www.example.org", 1, 0, [(5, "cdn.example.net"), (1, "93.184.216.34")]),
             "Result": {}, "Elapsed": 12345678}
        d.update(kw)
        return json.dumps(d)

    def test_answer_rcode_time(self):
        (r,) = feed_all(dp.AdGuardQueryLog("adguard"), [self.line()])
        self.assertEqual(r["answers"], ["cdn.example.net", "93.184.216.34"])
        self.assertEqual((r["rcode"], r["qtype"], r["client_ip"], r["client_mac"]), ("NOERROR", "A", "::ffff:192.168.1.5", ""))
        self.assertEqual(r["ts"], "2026-12-07 00:30:16.123")
        self.assertAlmostEqual(r["rtt"], 0.012345678)

    def test_filtered_nxdomain_counts_as_blocked(self):
        (r,) = feed_all(dp.AdGuardQueryLog("adguard"),
                        [self.line(QH="ads.example", Answer=dns_response("ads.example", 1, 3), Result={"IsFiltered": True})])
        self.assertEqual((r["rcode"], r["answers"]), ("NXDOMAIN", ["0.0.0.0"]))

    def test_uid_is_stable(self):
        a = feed_all(dp.AdGuardQueryLog("adguard"), [self.line()])[0]["uid"]
        b = feed_all(dp.AdGuardQueryLog("adguard"), [self.line()])[0]["uid"]
        self.assertEqual(a, b)


PIHOLE = """\
Dec  6 19:30:01 dnsmasq[123]: query[A] www.example.org from 192.168.1.5
Dec  6 19:30:01 dnsmasq[123]: forwarded www.example.org to 1.1.1.1
Dec  6 19:30:01 dnsmasq[123]: reply www.example.org is <CNAME>
Dec  6 19:30:01 dnsmasq[123]: reply cdn.example.net is 93.184.216.34
Dec  6 19:30:01 dnsmasq[123]: reply cdn.example.net is 93.184.216.35
Dec  6 19:30:02 dnsmasq[123]: query[AAAA] ads.example from 192.168.1.6
Dec  6 19:30:02 dnsmasq[123]: gravity blocked ads.example is ::
Dec  6 19:30:02 dnsmasq[123]: query[A] nope.example from 192.168.1.5
Dec  6 19:30:02 dnsmasq[123]: reply nope.example is NXDOMAIN
Dec  6 19:30:03 dnsmasq[123]: query[A] tracker.example from 192.168.1.7
Dec  6 19:30:03 dnsmasq[123]: regex blacklisted tracker.example is NXDOMAIN
Dec  6 19:30:04 dnsmasq[123]: query[A] slow.example from 192.168.1.5
"""


class TestDnsmasq(unittest.TestCase):
    def rows(self, text, **opts):
        return {r["query"]: r for r in feed_all(dp.Dnsmasq("pihole", **opts), text.splitlines(True))}

    def test_pihole_log(self):
        r = self.rows(PIHOLE)
        self.assertEqual(r["www.example.org"]["answers"], ["cdn.example.net", "93.184.216.34", "93.184.216.35"])
        self.assertEqual(r["ads.example"]["answers"], ["::", ])          # blocked with an address: kept as is
        self.assertEqual((r["nope.example"]["rcode"], r["nope.example"]["answers"]), ("NXDOMAIN", []))
        self.assertEqual((r["tracker.example"]["rcode"], r["tracker.example"]["answers"]), ("NXDOMAIN", ["0.0.0.0"]))
        self.assertEqual(r["slow.example"]["answers"], [])                # never answered: flushed
        self.assertEqual(r["www.example.org"]["client_ip"], "::ffff:192.168.1.5")
        self.assertEqual(len(r), 5)

    def test_timezone(self):
        r = self.rows("Jan  2 03:04:05 dnsmasq[1]: query[A] a.example from 10.0.0.2\n", tz="Europe/Berlin")
        ts = datetime.strptime(r["a.example"]["ts"], "%Y-%m-%d %H:%M:%S.%f")
        self.assertEqual((ts.month, ts.day, ts.hour), (1, 2, 2))  # 03:04 CET = 02:04 UTC

    def test_year_rollover(self):
        p = dp.Dnsmasq("x")
        jan = datetime(2027, 1, 1, 0, 5, tzinfo=timezone.utc)
        self.assertEqual(datetime.fromtimestamp(p._ts("Dec 31 23:59:59", now=jan), timezone.utc).year, 2026)
        self.assertEqual(datetime.fromtimestamp(p._ts("Jan  1 00:01:00", now=jan), timezone.utc).year, 2027)

    def test_a_and_aaaa_without_serial(self):
        text = ("Dec  6 19:30:01 dnsmasq[1]: query[A] www.example.org from 192.168.1.5\n"
                "Dec  6 19:30:01 dnsmasq[1]: query[AAAA] www.example.org from 192.168.1.5\n"
                "Dec  6 19:30:01 dnsmasq[1]: forwarded www.example.org to 1.1.1.1\n"
                "Dec  6 19:30:01 dnsmasq[1]: forwarded www.example.org to 1.1.1.1\n"
                "Dec  6 19:30:01 dnsmasq[1]: reply www.example.org is <CNAME>\n"
                "Dec  6 19:30:01 dnsmasq[1]: reply cdn.example.net is 93.184.216.34\n"
                "Dec  6 19:30:01 dnsmasq[1]: reply cdn.example.net is 93.184.216.35\n"
                "Dec  6 19:30:01 dnsmasq[1]: reply www.example.org is <CNAME>\n"
                "Dec  6 19:30:01 dnsmasq[1]: reply cdn.example.net is 2606:2800::1\n"
                "Dec  6 19:30:02 dnsmasq[1]: query[A] gone.example from 192.168.1.5\n"
                "Dec  6 19:30:02 dnsmasq[1]: query[AAAA] gone.example from 192.168.1.5\n"
                "Dec  6 19:30:02 dnsmasq[1]: reply gone.example is NXDOMAIN\n"
                "Dec  6 19:30:02 dnsmasq[1]: reply gone.example is NXDOMAIN\n")
        rows = {(r["query"], r["qtype"]): (r["rcode"], r["answers"]) for r in feed_all(dp.Dnsmasq("x"), text.splitlines(True))}
        self.assertEqual(rows, {
            ("www.example.org", "A"): ("NOERROR", ["cdn.example.net", "93.184.216.34", "93.184.216.35"]),
            ("www.example.org", "AAAA"): ("NOERROR", ["cdn.example.net", "2606:2800::1"]),
            ("gone.example", "A"): ("NXDOMAIN", []),
            ("gone.example", "AAAA"): ("NXDOMAIN", []),
        })

    def by_client(self, text):
        return [(r["client_ip"].replace("::ffff:", ""), r["query"], r["answers"])
                for r in feed_all(dp.Dnsmasq("x"), ["Dec  6 19:30:01 dnsmasq[1]: " + l + "\n" for l in text.splitlines()])]

    def test_repeat_and_cached_lookups_keep_their_own_answers(self):
        self.assertEqual(self.by_client(
            "query[A] x.com from 10.0.0.5\nreply x.com is 1.2.3.4\nreply x.com is 1.2.3.5\n"
            "query[A] x.com from 10.0.0.6\ncached x.com is 1.2.3.4\ncached x.com is 1.2.3.5"),
            [("10.0.0.5", "x.com", ["1.2.3.4", "1.2.3.5"]), ("10.0.0.6", "x.com", ["1.2.3.4", "1.2.3.5"])])

    def test_repeat_blocked_lookups_are_each_blocked(self):
        self.assertEqual(self.by_client(
            "query[A] ads.com from 10.0.0.5\ngravity blocked ads.com is 0.0.0.0\n"
            "query[A] ads.com from 10.0.0.6\ngravity blocked ads.com is 0.0.0.0"),
            [("10.0.0.5", "ads.com", ["0.0.0.0"]), ("10.0.0.6", "ads.com", ["0.0.0.0"])])

    def test_cname_without_target_does_not_take_the_next_reply(self):
        self.assertEqual(self.by_client(
            "query[A] w.com from 10.0.0.1\nquery[A] o.com from 10.0.0.2\n"
            "reply w.com is <CNAME>\nreply o.com is 9.9.9.9"),
            [("10.0.0.1", "w.com", []), ("10.0.0.2", "o.com", ["9.9.9.9"])])

    def test_hostname_prefixed_syslog(self):
        r = self.rows("Dec  6 19:30:01 pi dnsmasq[1]: query[A] a.example from 10.0.0.2\n"
                      "Dec  6 19:30:01: reply a.example is 1.2.3.4\n")
        self.assertEqual(r["a.example"]["answers"], ["1.2.3.4"])

    def test_serial_matching(self):
        text = ("Dec  6 19:30:01 dnsmasq[1]: 10 192.168.1.5/5000 query[A] a.example from 192.168.1.5\n"
                "Dec  6 19:30:01 dnsmasq[1]: 11 192.168.1.6/5001 query[A] a.example from 192.168.1.6\n"
                "Dec  6 19:30:01 dnsmasq[1]: 11 192.168.1.6/5001 reply a.example is 1.1.1.1\n"
                "Dec  6 19:30:01 dnsmasq[1]: 10 192.168.1.5/5000 reply a.example is 2.2.2.2\n")
        rows = feed_all(dp.Dnsmasq("x"), text.splitlines(True))
        self.assertEqual({r["client_ip"]: r["answers"] for r in rows},
                         {"::ffff:192.168.1.5": ["2.2.2.2"], "::ffff:192.168.1.6": ["1.1.1.1"]})

    def test_garbage_is_ignored(self):
        self.assertEqual(feed_all(dp.Dnsmasq("x"), ["not a log line\n", "Dec  6 19:30:01 dnsmasq[1]: started\n"]), [])


class TestLeases(unittest.TestCase):
    def test_leases(self):
        rows = feed_all(dp.DnsmasqLeases("leases"), [
            "1765100000 AA:BB:CC:DD:EE:01 192.168.1.5 laptop 01:aa:bb:cc:dd:ee:01\n",
            "1765100000 aa:bb:cc:dd:ee:02 192.168.1.6 * *\n",
            "duid 00:01:00:01:2a:2b\n",
        ])
        self.assertEqual([(r["ip"], r["mac"], r["host"]) for r in rows],
                         [("::ffff:192.168.1.5", "aa:bb:cc:dd:ee:01", "laptop"), ("::ffff:192.168.1.6", "aa:bb:cc:dd:ee:02", "")])


class Captured(unittest.TestCase):
    """Run sources with ClickHouse calls replaced by recorders."""

    def setUp(self):
        self.inserts, self.cursor_ms = [], 0
        self._orig = (ingest.ch_insert, ingest.ch_query, ingest.BACKFILL_HOURS)
        ingest.BACKFILL_HOURS = 24 * 3650  # fixture lines are dated; first start backfills them all
        ingest.ch_insert = lambda table, rows: self.inserts.append((table, list(rows)))

        def fake_query(sql, params=None):
            if "ip_device" in sql:  # MAC lookup: every IP maps to a fixed MAC
                return "\n".join(f"{ip}\taa:aa:aa:aa:aa:aa" for ip in json.loads(params["ips"].replace("'", '"')))
            return str(self.cursor_ms)
        ingest.ch_query = fake_query

    def tearDown(self):
        ingest.ch_insert, ingest.ch_query, ingest.BACKFILL_HOURS = self._orig


class TestFileSource(Captured):
    def test_tail_rotation_and_mac_fill(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "pihole.log")
            lines = PIHOLE.splitlines(True)
            with open(path, "w") as fh:
                fh.writelines(lines[:5])
            src = ingest.FileSource({"name": "pihole", "source": "file", "parser": "pihole", "path": path})
            src.step()
            os.rename(path, path + ".1")             # logrotate
            with open(path, "w") as fh:
                fh.writelines(lines[5:9])
            src.step()                               # notices the rotation
            src.step()                               # reads the new file
            src.close()
            rows = [r for _, rs in self.inserts for r in rs]
            self.assertEqual(sorted(r["query"] for r in rows), ["ads.example", "nope.example", "www.example.org"])
            self.assertTrue(all(r["client_mac"] == "aa:aa:aa:aa:aa:aa" for r in rows))
            self.assertTrue(all(t == "netsight.dns_raw" for t, _ in self.inserts))

    def test_live_tail_waits_for_reply(self):
        t = datetime.now(timezone.utc)
        now = f"{t:%b} {t.day:>2} {t:%H:%M:%S}"
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "pihole.log")
            with open(path, "w") as fh:
                fh.write(f"{now} dnsmasq[1]: query[A] live.example from 192.168.1.5\n")
            src = ingest.FileSource({"name": "pihole", "source": "file", "parser": "pihole", "path": path})
            src.step()                                   # caught up, reply not logged yet
            self.assertEqual(self.inserts, [])
            with open(path, "a") as fh:
                fh.write(f"{now} dnsmasq[1]: reply live.example is 9.9.9.9\n")
            src.step()
            src.parser.hold = -1                          # pretend the hold time has passed
            src.step()
            src.close()
        rows = [r for _, rs in self.inserts for r in rs]
        self.assertEqual([(r["query"], r["answers"]) for r in rows], [("live.example", ["9.9.9.9"])])

    def test_partial_last_line_survives_rotation(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "pihole.log")
            t = datetime.now(timezone.utc)
            now = f"{t:%b} {t.day:>2} {t:%H:%M:%S}"
            with open(path, "w") as fh:
                fh.write(f"{now} dnsmasq[1]: query[A] a.example from 10.0.0.2\n"
                         f"{now} dnsmasq[1]: reply a.example is 1.2.3.4")   # no newline
            src = ingest.FileSource({"name": "p", "source": "file", "parser": "pihole", "path": path})
            src.step()
            os.rename(path, path + ".1")
            with open(path, "w") as fh:
                fh.write(f"{now} dnsmasq[1]: query[A] b.example from 10.0.0.2\n")
            src.step()
            src.step()
            src.parser.hold = -1
            src.step()
            src.close()
        rows = {r["query"]: r["answers"] for _, rs in self.inserts for r in rs}
        self.assertEqual(rows, {"a.example": ["1.2.3.4"], "b.example": []})

    def test_cursor_millisecond_is_exclusive(self):
        # The cursor comes back from ClickHouse as exact integer ms; ms/1000 as a float, formatted by the
        # truncating ts_str, would read e.g. .289 for .290 and let the stored row through again.
        for frac in ("290", "001", "999", "577"):
            with self.subTest(frac=frac):
                ms = 1765049401000 + int(frac)
                src = ingest.FileSource({"name": "z", "source": "file", "parser": "zeek_dns", "path": "/dev/null"})
                src.since = ms / 1000
                rows = [{"ts": f"2025-12-06 19:30:01.{frac}"}, {"ts": f"2025-12-06 19:30:01.{int(frac) - 1:03d}"},
                        {"ts": f"2025-12-06 19:30:0{1 if frac != '999' else 2}.{(int(frac) + 1) % 1000:03d}"}]
                kept = src._new(rows)
                self.assertEqual(len(kept), 1, kept)

    def test_rows_survive_a_failed_insert(self):
        calls = {"n": 0}
        real = ingest.ch_insert

        def flaky(table, rows):
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError("insert into netsight.dns_raw failed after retries")
            real(table, rows)
        ingest.ch_insert = flaky
        with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as fh:
            fh.write(PIHOLE)
        try:
            src = ingest.FileSource({"name": "pihole", "source": "file", "parser": "pihole", "path": fh.name})
            with self.assertRaises(RuntimeError):
                src.step()
            src.step()                       # ClickHouse back: the held rows go first
            src.close()
        finally:
            os.remove(fh.name)
        self.assertEqual(sorted(r["query"] for _, rs in self.inserts for r in rs),
                         ["ads.example", "nope.example", "slow.example", "tracker.example", "www.example.org"])

    def test_skips_lines_before_cursor(self):
        self.cursor_ms = 4102444800000  # 2100-01-01: everything in the file is already stored
        with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as fh:
            fh.write(PIHOLE)
        try:
            src = ingest.FileSource({"name": "pihole", "source": "file", "parser": "pihole", "path": fh.name})
            src.step()
            src.close()
        finally:
            os.remove(fh.name)
        self.assertEqual([r for _, rs in self.inserts for r in rs], [])


class TestSnapshotSource(Captured):
    def test_reads_whole_file_each_interval(self):
        with tempfile.NamedTemporaryFile("w", suffix=".leases", delete=False) as fh:
            fh.write("1765100000 aa:bb:cc:dd:ee:01 192.168.1.5 laptop *\n")
        try:
            src = ingest.SnapshotSource({"name": "leases", "source": "snapshot", "parser": "dnsmasq_leases",
                                         "path": fh.name, "interval": 3600})
            src.step()
            src.step()  # within the interval: nothing
        finally:
            os.remove(fh.name)
        self.assertEqual([(t, len(rs)) for t, rs in self.inserts], [("netsight.hostmap_raw", 1)])


    def test_odd_line_is_skipped(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "hosts.json")
            with open(path, "w") as fh:
                for ip in ("192.0.2.300", "192.0.2.5"):
                    fh.write(json.dumps({"ts": time.time(), "ip": ip, "mac": "02:00:00:00:00:01"}) + "\n")
            ingest.SnapshotSource({"name": "h", "source": "snapshot", "parser": "net_hostmap", "path": path}).step()
        self.assertEqual([[r["ip"] for r in rs] for _, rs in self.inserts], [["::ffff:192.0.2.5"]])


class TestMacFill(Captured):
    def test_only_ip_only_parsers_are_filled(self):
        ingest.insert(dp.ZeekDNS("z"), [dp.dns_row(1765049401, "10.0.0.2", "a.example", "A", "NOERROR", [], "z")])
        ingest.insert(dp.Dnsmasq("p"), [dp.dns_row(1765049401, "10.0.0.2", "a.example", "A", "NOERROR", [], "p")])
        self.assertEqual([rs[0]["client_mac"] for _, rs in self.inserts], ["", "aa:aa:aa:aa:aa:aa"])


class TestLokiSource(Captured):
    """The live path: paging and cursor must behave like the old loki2ch."""

    def test_pages_then_window(self):
        line = GOLDEN["dns"][0][0]
        calls = []

        def fake_http(url, data=None, timeout=60):
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
            start, end = int(q["start"][0]), int(q["end"][0])
            calls.append((start, end, q["query"][0]))
            n = ingest.PAGE if len(calls) == 1 else 1      # first page full, second partial
            ts = start + 10**9
            values = [[str(ts + i), line] for i in range(n)]
            return json.dumps({"data": {"result": [{"values": values}]}}).encode()

        orig = ingest.http
        ingest.http = fake_http
        try:
            self.cursor_ms = int((time.time() - 3600) * 1000)
            src = ingest.LokiSource({"name": "netsight_dns", "source": "loki", "parser": "zeek_dns"})
            self.assertTrue(src.step())                     # full page: more to read
            first_end = src.pos
            src.step()
        finally:
            ingest.http = orig
        self.assertEqual(calls[0][2], '{logtype="netsight_dns"}')
        self.assertAlmostEqual(calls[1][0] / 1e9, first_end, places=3)   # resumed at the last ts seen
        self.assertAlmostEqual(src.pos, calls[1][1] / 1e9, places=3)     # partial page: whole window done
        self.assertEqual(sum(len(rs) for _, rs in self.inserts), ingest.PAGE + 1)
        self.assertTrue(all(r["client_mac"] == "aa:bb:cc:dd:ee:01" for _, rs in self.inserts for r in rs))


    def test_odd_line_does_not_hold_up_the_rest(self):
        good = json.loads(GOLDEN["dns"][0][0])
        now = time.time()
        lines = [json.dumps({**good, "ts": now - 60, **change}) for change in
                 ({}, {"id.orig_h": "192.0.2.300"}, {"id.resp_h": "dns"}, {"ts": now + 30 * 86400}, {"trans_id": 70000}, {})]
        body = json.dumps({"data": {"result": [{"values": [[str(int((now - 60) * 1e9)), line] for line in lines]}]}})
        self.cursor_ms = int((now - 3600) * 1000)
        src = ingest.LokiSource({"name": "netsight_dns", "source": "loki", "parser": "zeek_dns"})
        with mock.patch.object(ingest, "http", lambda *a, **kw: body.encode()):
            src.step()
        self.assertEqual([len(rs) for _, rs in self.inserts], [2])


class TestRowValues(unittest.TestCase):
    """Every parser hands ClickHouse an address and a time it can store, or skips the line."""

    def test_as_v6(self):
        self.assertEqual([dp.as_v6(a) for a in ("", "192.0.2.1", "2001:db8::1", "fe80::1%eth0")],
                         ["::", "::ffff:192.0.2.1", "2001:db8::1", "fe80::1"])
        for bad in ("192.0.2.300", "192.0.2", "nas", "x:y"):
            with self.subTest(bad), self.assertRaises(ValueError):
                dp.as_v6(bad)

    def test_row_times(self):
        now = time.time()
        line = {"uid": "C1", "id.orig_h": "192.0.2.1", "id.resp_h": "192.0.2.2", "id.resp_p": 443, "fingerprint": "f",
                "ip": "192.0.2.1", "mac": "02:00:00:00:00:01", "src": "192.0.2.1", "dst": "192.0.2.2", "app": "X"}
        for name in ("zeek_dns", "zeek_ssl", "zeek_ssh", "zeek_x509", "zeek_smb", "net_hostmap", "snort_appid",
                     "snort_appstats"):
            parser = dp.PARSERS[name]("s")
            self.assertEqual(len(parser.feed(json.dumps(dict(line, ts=now + 60)))), 1)
            for ts in (now + 30 * 86400, -5, float("nan")):
                with self.subTest(parser=name, ts=ts), self.assertRaises(ValueError):
                    parser.feed(json.dumps(dict(line, ts=ts)))

    def test_dnsmasq_client(self):
        p = dp.Dnsmasq("s")
        rows = feed_all(p, ["Dec  6 19:30:01 dnsmasq[1]: query[A] a.example from 192.0.2.1\n",
                            "Dec  6 19:30:01 dnsmasq[1]: query[A] b.example from nas\n",
                            "Dec  6 19:30:09 dnsmasq[1]: query[A] c.example from 192.0.2.1\n"])
        self.assertEqual([r["query"] for r in rows], ["a.example", "c.example"])

    def test_half_a_surrogate_pair_in_a_name(self):
        row = dp.dns_row(time.time(), "192.0.2.1", "x\ud800.example", "A", "", [], "s")
        self.assertEqual(row["query"], "x\ud800.example")


class TestResume(Captured):
    """Restart with a ClickHouse stand-in that applies the resume query's time limit to the stored rows."""

    def setUp(self):
        super().setUp()

        def fake_query(sql, params=None):
            n, unit = re.search(r"now\(\) \+ INTERVAL (\d+) (SECOND|MINUTE)", sql).groups()
            limit = ingest.ms_cut(int((time.time() + int(n) * {"SECOND": 1, "MINUTE": 60}[unit]) * 1000))
            stored = [r["ts"] for r in self.stored() if r["ts"] <= limit]
            if not stored:
                return "0"
            newest = datetime.strptime(max(stored), "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=timezone.utc)
            return str(round(newest.timestamp() * 1000))
        ingest.ch_query = fake_query

    def stored(self):
        return [r for _, rs in self.inserts for r in rs]

    def line(self, ts, uid):
        return json.dumps({**json.loads(GOLDEN["dns"][0][0]), "ts": ts, "uid": uid})

    def test_file_with_clock_ahead_is_stored_once(self):
        now = time.time()
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "dns.log")

            def run():   # one run of the worker
                src = ingest.FileSource({"name": "z", "source": "file", "parser": "zeek_dns", "path": path})
                src.step()
                src.close()
            with open(path, "w") as fh:   # a sensor set to a time zone three hours ahead
                fh.writelines(self.line(now + 3 * 3600 + i, f"a{i}") + "\n" for i in range(3))
            run()
            run()
            with open(path, "a") as fh:
                fh.write(self.line(now + 3 * 3600 + 5, "a5") + "\n")
            run()
        self.assertEqual([r["uid"] for r in self.stored()], ["a0", "a1", "a2", "a5"])

    def test_loki_and_api_resume_no_later_than_now(self):
        now = time.time()
        self.inserts.append(("t", dp.ZeekDNS("z").feed(self.line(now + 3 * 3600, "a"))))
        loki = ingest.LokiSource({"name": "z", "source": "loki", "parser": "zeek_dns", "lag": 1})
        with mock.patch.object(ingest, "http", lambda *a, **kw: b"{}"):
            loki.step()
        self.assertLess(loki.pos, time.time())
        api = ingest.SOURCES["pihole_api"]({"name": "z", "source": "pihole_api", "parser": "pihole_api",
                                            "url": "http://pihole.example"})
        api.fetch = lambda lo, hi: []
        api.step()
        self.assertLess(api.since, time.time() * 1000)


class TestInsert(unittest.TestCase):
    """ch_insert against a ClickHouse stand-in: it refuses rows with n = "bad", and inserts of over 100 days."""

    def setUp(self):
        self.stored, self.errors = [], []
        for p in (mock.patch.object(ingest, "http", self.http), mock.patch.object(ingest.time, "sleep", lambda s: None)):
            p.start()
            self.addCleanup(p.stop)

    def http(self, url, data=None, **kw):
        if self.errors:
            e = self.errors.pop(0)
            if e:
                raise e
        rows = [json.loads(line) for line in data.decode("utf-8").split("\n")]
        if any(r["n"] == "bad" for r in rows):
            raise self.error(400, 27)
        if len({r.get("day") for r in rows}) > 100:
            raise self.error(500, 252)
        self.stored.extend(rows)

    def error(self, status, code=None):
        headers = Message()
        if code:
            headers["X-ClickHouse-Exception-Code"] = str(code)
        return urllib.error.HTTPError("http://clickhouse.example", status, "error", headers, None)

    def test_only_the_bad_row_is_skipped(self):
        rows = [{"n": i} for i in range(20)]
        rows[7] = rows[13] = {"n": "bad"}
        ingest.ch_insert("t", rows)
        self.assertEqual([r["n"] for r in self.stored], [i for i in range(20) if i not in (7, 13)])

    def test_many_days_are_all_stored(self):
        rows = [{"n": i, "day": i} for i in range(250)]
        ingest.ch_insert("t", rows)
        self.assertEqual(self.stored, rows)

    def test_half_a_surrogate_pair(self):
        ingest.ch_insert("t", [{"n": "a\ud800b"}, {"n": "\U0001f600 \u00e9\n"}])
        self.assertEqual([r["n"] for r in self.stored], ["a?b", "\U0001f600 \u00e9\n"])

    def test_other_errors_never_skip_a_row(self):
        for e in (urllib.error.URLError(ConnectionRefusedError()), TimeoutError(), self.error(400), self.error(403, 516),
                  self.error(401, 194), self.error(404, 60), self.error(500, 241), self.error(503)):
            with self.subTest(e):
                self.stored.clear()
                self.errors = [e] * 10
                with self.assertRaises(RuntimeError):
                    ingest.ch_insert("t", [{"n": 1}])
                self.assertEqual(self.stored, [])
                self.errors = [e] * 3   # back before it gives up
                ingest.ch_insert("t", [{"n": 1}])
                self.assertEqual(self.stored, [{"n": 1}])

    def test_outage_between_the_halves(self):
        self.errors = [None, None] + [urllib.error.URLError("away")] * 20
        ingest.ch_insert("t", [{"n": 1}, {"n": 2}, {"n": 3}, {"n": "bad"}])
        self.assertEqual([r["n"] for r in self.stored], [1, 2, 3])


class TestConfig(unittest.TestCase):
    def test_no_sources_is_an_error(self):
        with self.assertRaises(ValueError):
            ingest.load_config({})

    def test_logtypes_compat(self):
        cfgs = ingest.load_config({"LOGTYPES": "zeek_dns,netsight_dns,netsight_hostmap"})
        self.assertEqual([(c["name"], c["parser"]) for c in cfgs],
                         [("zeek_dns", "zeek_dns"), ("netsight_dns", "zeek_dns"), ("netsight_hostmap", "net_hostmap")])

    def test_rejects(self):
        for bad in ([], [{"name": "a", "source": "kafka", "parser": "zeek_dns"}],
                    [{"name": "a", "source": "file", "parser": "pihole"}],
                    [{"name": "a", "source": "loki", "parser": "nope"}],
                    [{"name": "a", "source": "loki", "parser": "zeek_dns"}] * 2):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ingest.load_config({"NETSIGHT_INGEST": json.dumps(bad)})


class TestSnortAppId(unittest.TestCase):
    def test_appid_line(self):
        rows = feed_all(dp.PARSERS["snort_appid"]("snort_appid"), [
            '{"ts": 1796694315.290424, "src": "192.168.1.14", "dst": "104.18.10.47", "sport": 51888, "dport": 443, '
            '"proto": 6, "app": "HTTPS", "events": 12}',
            '{"ts": 1796694316, "src": "2606:4700::1", "dst": "192.168.1.14", "sport": 53, "dport": 5000, "proto": "udp", "app": "DNS"}',
            '{"ts": 1796694317, "src": "192.168.1.14", "dst": "1.1.1.1", "app": ""}',
        ])
        self.assertEqual(rows, [
            {"ts": "2026-12-08 01:45:15.290", "src_ip": "::ffff:192.168.1.14", "dst_ip": "::ffff:104.18.10.47",
             "src_port": 51888, "dst_port": 443, "proto": "TCP", "app": "HTTPS", "events": 12, "sensor": "snort_appid"},
            {"ts": "2026-12-08 01:45:16.000", "src_ip": "2606:4700::1", "dst_ip": "::ffff:192.168.1.14",
             "src_port": 53, "dst_port": 5000, "proto": "UDP", "app": "DNS", "events": 1, "sensor": "snort_appid"},
        ])

    def test_appstats_u2openappid_and_json(self):
        rows = feed_all(dp.PARSERS["snort_appstats"]("snort_appstats"), [
            'statTime="1796694300",appName="HTTPS",txBytes="732803",rxBytes="1447511"',
            'statTime="1796694300",appName="Google APIs",txBytes="2738",rxBytes="7098"\n',
            '{"ts": 1796694600, "app": "DNS", "tx": 10, "rx": 20}',
            'garbage',
        ])
        self.assertEqual([(r["ts"], r["app"], r["tx_bytes"], r["rx_bytes"]) for r in rows], [
            ("2026-12-08 01:45:00", "HTTPS", 732803, 1447511), ("2026-12-08 01:45:00", "Google APIs", 2738, 7098),
            ("2026-12-08 01:50:00", "DNS", 10, 20)])

    def test_config_and_cursor_tables(self):
        cfg = ingest.load_config({"NETSIGHT_INGEST": json.dumps([
            {"name": "snort_appid", "source": "loki", "parser": "snort_appid"},
            {"name": "snort_appstats", "source": "loki", "parser": "snort_appstats"}])})
        for c in cfg:
            table = dp.PARSERS[c["parser"]].table
            self.assertIn(table, ingest.TABLES)
            self.assertIn(table, ingest.CURSORS)
        with self.assertRaises(ValueError):  # a snapshot would re-count every interval
            ingest.validate([{"name": "x", "source": "snapshot", "parser": "snort_appstats", "path": "/x"}])


class TestSnortAppIdFile(Captured):
    def test_restart_keeps_the_rest_of_a_partly_stored_period(self):
        lines = ['statTime="1796694300",appName="HTTPS",txBytes="1",rxBytes="2"\n',
                 'statTime="1796694300",appName="DNS",txBytes="3",rxBytes="4"\n',
                 'statTime="1796694000",appName="SSH",txBytes="5",rxBytes="6"\n']
        self.cursor_ms = 1796694300 * 1000  # the newest stored period: maybe only partly stored
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "stats.log")
            with open(path, "w") as fh:
                fh.writelines(lines)
            src = ingest.FileSource({"name": "snort_appstats", "source": "file", "parser": "snort_appstats", "path": path})
            src.step()
            src.close()
        rows = [r for _, rs in self.inserts for r in rs]
        self.assertEqual(sorted(r["app"] for r in rows), ["DNS", "HTTPS"])  # the older period was stored
        self.assertTrue(all(t == "netsight.appid_stats" for t, _ in self.inserts))

    def test_record_time_t_wins_over_forwarder_ts(self):
        # Cyros forwarder shape: {source, host, event, ts: <ship time RFC3339>, ...the converter's fields}
        line = json.dumps({"source": "network", "host": "fw", "event": "snort_appid", "ts": "2026-12-08T02:10:03Z",
                           "t": 1796694315.5, "src": "10.0.0.1", "dst": "1.1.1.1", "sport": 1, "dport": 443,
                           "proto": 6, "app": "HTTPS"})
        self.assertEqual(dp.PARSERS["snort_appid"]("a").feed(line)[0]["ts"], "2026-12-08 01:45:15.500")
        stats = json.dumps({"ts": "2026-12-08T02:10:03Z", "t": 1796694300, "app": "DNS", "tx": 1, "rx": 2})
        self.assertEqual(dp.PARSERS["snort_appstats"]("s").feed(stats)[0]["ts"], "2026-12-08 01:45:00")
        with self.assertRaises(ValueError):  # only the forwarder's string ts: no record time
            dp.PARSERS["snort_appid"]("a").feed(json.dumps({"ts": "2026-12-08T02:10:03Z", "src": "10.0.0.1",
                                                           "dst": "1.1.1.1", "app": "X"}))

    def test_bad_values_are_skipped_not_sent(self):
        p = dp.PARSERS["snort_appid"]("snort_appid")
        good = {"ts": 1796694315, "src": "10.0.0.1", "dst": "fd00::1", "sport": 1, "dport": 2, "proto": 58, "app": "X"}
        self.assertEqual(p.feed(json.dumps(good))[0]["proto"], "IPv6-ICMP")
        self.assertEqual(p.feed("  \n"), [])
        for bad in ({"sport": 70000}, {"events": -1}, {"src": "10.0.0.999"}, {"ts": 9e12}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                p.feed(json.dumps(dict(good, **bad)))
        with self.assertRaises(ValueError):
            dp.PARSERS["snort_appstats"]("s").feed('statTime="1796694300",appName="X",txBytes="-5",rxBytes="0"')


if __name__ == "__main__":
    unittest.main()
