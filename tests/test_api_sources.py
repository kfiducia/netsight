"""HTTP API ingest sources (adguard_api, pihole_api) against local fake servers.

The fakes answer like the real APIs, as documented in AdGuard Home's openapi/openapi.yaml (/querylog,
QueryLogItem; paging semantics from internal/querylog: older_than is strict, newest first) and Pi-hole
FTL's src/api/docs/content/specs/{auth,queries}.yaml (from inclusive, until exclusive, ORDER BY id DESC,
cursor = id <= cursor, start = offset). Stdlib only; ClickHouse calls are captured as in test_ingest.
"""
import base64
import calendar
import contextlib
import importlib.util
import io
import json
import os
import sys
import threading
import time
import unittest
import unittest.mock
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO_ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))   # test_ingest's DNS message builder
import dns_parsers as dp  # noqa: E402

spec = importlib.util.spec_from_file_location("ingest", os.path.join(REPO_ROOT, "ingest.py"))
ingest = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ingest)

ADGUARD_PW = "s3cret-adguard-pw"
PIHOLE_PW = "s3cret-pihole-pw"


def rfc3339(ns, offset_min=0):
    """Like Go's time.RFC3339Nano in a zone `offset_min` from UTC (trailing zeros trimmed)."""
    local = ns + offset_min * 60 * 10**9
    s = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(local // 10**9))
    frac = f"{local % 10**9:09d}".rstrip("0")
    if frac:
        s += "." + frac
    if offset_min == 0:
        return s + "Z"
    sign = "+" if offset_min > 0 else "-"
    return s + f"{sign}{abs(offset_min) // 60:02d}:{abs(offset_min) % 60:02d}"


def adguard_item(ns, name="www.example.org", client="192.168.1.5", qtype="A", answer=None, reason="NotFilteredNotFound",
                 status="NOERROR", elapsed="12.345", offset_min=0, rules=()):
    """A QueryLogItem as GET /control/querylog returns it."""
    d = {
        "answer_dnssec": False, "cached": False, "client": client,
        "client_info": {"disallowed": False, "disallowed_rule": "", "name": "", "whois": {}},
        "client_proto": "", "elapsedMs": elapsed,
        "question": {"class": "IN", "name": name, "type": qtype},
        "reason": reason, "rules": [{"filter_list_id": 1, "text": r} for r in rules],
        "time": rfc3339(ns, offset_min), "upstream": "https://dns10.quad9.net:443/dns-query",
    }
    if answer is None:
        answer = [{"type": "A", "value": "93.184.216.34", "ttl": 55}]
    if status is not None:       # AdGuard omits status/answer when it stored no answer message
        d["status"] = status
        if answer:
            d["answer"] = answer
    return d


def pihole_item(qid, t, domain="www.example.org", client="192.168.1.5", qtype="A", status="FORWARDED",
                reply="IP", reply_time=0.019, cname=None):
    """One entry of GET /api/queries -> queries[]."""
    return {"time": t, "type": qtype, "domain": domain, "cname": cname, "status": status,
            "client": {"ip": client, "name": "desktop.lan"}, "dnssec": "INSECURE",
            "reply": {"type": reply, "time": reply_time}, "list_id": None, "upstream": "localhost#5353",
            "id": qid, "ede": {"code": 0, "text": None}}


class FakeBlocker:
    """AdGuard Home and Pi-hole v6 query-log APIs on 127.0.0.1 (one server, both path sets)."""

    def __init__(self):
        self.adguard, self.pihole = [], []       # entries, any order
        self.sids, self.logins, self.requests = set(), 0, []
        self.pihole_password = PIHOLE_PW
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def send(self, code, obj):
                body = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                u = urllib.parse.urlsplit(self.path)
                q = dict(urllib.parse.parse_qsl(u.query))
                fake.requests.append((u.path, q, dict(self.headers)))
                if u.path == "/control/querylog":
                    want = "Basic " + base64.b64encode(f"netsight:{ADGUARD_PW}".encode()).decode()
                    if self.headers.get("Authorization") != want:
                        self.send_response(401)
                        self.send_header("WWW-Authenticate", 'Basic realm="Restricted"')
                        self.end_headers()
                        return
                    return self.send(200, fake.querylog(q))
                if u.path == "/api/queries":
                    if self.headers.get("X-FTL-SID") not in fake.sids:
                        return self.send(401, {"error": {"key": "unauthorized", "message": "Unauthorized",
                                                         "hint": None}, "took": 0.001})
                    return self.send(200, fake.queries(q))
                self.send(404, {})

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
                fake.requests.append((self.path, {}, dict(self.headers)))
                if self.path == "/api/auth":
                    fake.logins += 1
                    if body.get("password") != fake.pihole_password:
                        return self.send(401, {"session": {"valid": False, "totp": False, "sid": None, "csrf": None,
                                                           "validity": -1, "message": "password incorrect"},
                                               "took": 0.003})
                    sid = f"sid{fake.logins}+abc="
                    fake.sids.add(sid)
                    return self.send(200, {"session": {"valid": True, "totp": False, "sid": sid, "csrf": "csrf",
                                                       "validity": 1800, "message": "correct password"},
                                           "took": 0.003})
                self.send(404, {})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def querylog(self, q):
        """internal/querylog: newest first; older_than skips entries not strictly before it; then offset, limit."""
        limit, offset = int(q.get("limit", 500)), int(q.get("offset", 0))
        older = dp.rfc3339_ns(q["older_than"]) if q.get("older_than") else None
        ents = sorted(self.adguard, key=lambda d: -dp.rfc3339_ns(d["time"]))
        if older is not None:
            ents = [d for d in ents if dp.rfc3339_ns(d["time"]) < older]
        ents = ents[offset:offset + limit]
        return {"data": ents, "oldest": ents[-1]["time"] if ents else ""}

    def queries(self, q):
        """FTL api_queries(): from >=, until <, id <= cursor, ORDER BY id DESC, start offset, length."""
        ents = list(self.pihole)
        if "from" in q:
            ents = [d for d in ents if d["time"] >= float(q["from"])]
        if "until" in q:
            ents = [d for d in ents if d["time"] < float(q["until"])]
        cursor = int(q["cursor"]) if "cursor" in q else None
        if cursor is not None:
            ents = [d for d in ents if d["id"] <= cursor]
        ents.sort(key=lambda d: -d["id"])
        start, length = int(q.get("start", 0)), int(q.get("length", 100))
        page = ents[start:start + length]
        max_id = max((d["id"] for d in self.pihole), default=0)
        return {"queries": page, "cursor": cursor if cursor is not None else max_id,
                "recordsTotal": len(self.pihole), "recordsFiltered": len(ents), "draw": 0,
                "earliest_timestamp": min((d["time"] for d in self.pihole), default=0.0),
                "earliest_timestamp_disk": 0.0, "took": 0.001}


class ApiCase(unittest.TestCase):
    """Sources run against the fake; ClickHouse is replaced by recorders (cursor from self.cursor_ms)."""

    def setUp(self):
        self.fake = FakeBlocker()
        self.addCleanup(self.fake.close)
        self.inserts = []
        self.now = time.time()
        self.cursor_ms = int((self.now - 1800) * 1000)     # half an hour of history to backfill
        orig = (ingest.ch_insert, ingest.ch_query)
        ingest.ch_insert = lambda table, rows: self.inserts.append((table, list(rows)))

        def fake_query(sql, params=None):
            if "ip_device" in sql:
                return "\n".join(f"{ip}\taa:aa:aa:aa:aa:aa" for ip in json.loads(params["ips"].replace("'", '"')))
            return str(self.cursor_ms)
        ingest.ch_query = fake_query
        self.addCleanup(lambda: setattr(ingest, "ch_insert", orig[0]) or setattr(ingest, "ch_query", orig[1]))
        os.environ["NS_TEST_ADGUARD_PW"] = ADGUARD_PW
        os.environ["NS_TEST_PIHOLE_PW"] = PIHOLE_PW
        self.addCleanup(os.environ.pop, "NS_TEST_ADGUARD_PW", None)
        self.addCleanup(os.environ.pop, "NS_TEST_PIHOLE_PW", None)

    def rows(self):
        return [r for _, rs in self.inserts for r in rs]

    def run_source(self, src, max_steps=50):
        for _ in range(max_steps):
            src.next = 0.0                 # don't wait out the interval in tests
            if not src.step():
                return
        self.fail("source never caught up")

    def adguard(self, **kw):
        cfg = {"name": "adguard", "source": "adguard_api", "url": self.fake.url, "username": "netsight",
               "password_env": "NS_TEST_ADGUARD_PW", **kw}
        ingest.validate([cfg])
        return ingest.SOURCES[cfg["source"]](cfg)

    def pihole(self, **kw):
        cfg = {"name": "pihole", "source": "pihole_api", "url": self.fake.url, "password_env": "NS_TEST_PIHOLE_PW", **kw}
        ingest.validate([cfg])
        return ingest.SOURCES[cfg["source"]](cfg)


def ns_at(epoch_s):
    return int(epoch_s * 10**9)


def ts_ms(ts):
    """A stored row's ts string -> the integer ms ClickHouse's toUnixTimestamp64Milli(max(ts)) returns."""
    return calendar.timegm(time.strptime(ts[:19], "%Y-%m-%d %H:%M:%S")) * 1000 + int(ts[20:23])


class TestAdGuardParser(unittest.TestCase):
    def test_answers_rcode_time(self):
        it = adguard_item(ns_at(1765065016.123456), answer=[
            {"type": "CNAME", "value": "CDN.example.net.", "ttl": 60},
            {"type": "A", "value": "93.184.216.34", "ttl": 60},
            {"type": "HTTPS", "value": "1 . alpn=\"h2\"", "ttl": 60}], offset_min=-300)
        (r,) = dp.AdGuardApi("adguard").feed(it)
        self.assertEqual(r["answers"], ["cdn.example.net", "93.184.216.34"])
        self.assertEqual((r["rcode"], r["qtype"], r["query"], r["client_ip"]), ("NOERROR", "A", "www.example.org", "::ffff:192.168.1.5"))
        self.assertEqual(r["ts"], dp.ts_str(1765065016.123456))
        self.assertAlmostEqual(r["rtt"], 0.012345)
        self.assertTrue(r["uid"].startswith("N"))           # ip_seen_mv skips IP-only rows by this prefix

    def test_blocked(self):
        p = dp.AdGuardApi("adguard")
        nx = adguard_item(ns_at(1765065016), name="ads.example", reason="FilteredBlackList", status="NXDOMAIN",
                          answer=[], rules=["||ads.example^"])
        null_ip = adguard_item(ns_at(1765065016), name="ads.example", reason="FilteredBlackList",
                               answer=[{"type": "A", "value": "0.0.0.0", "ttl": 10}])
        no_msg = adguard_item(ns_at(1765065016), name="ads.example", reason="FilteredBlockedService", status=None)
        allowed = adguard_item(ns_at(1765065016), reason="NotFilteredWhiteList", answer=[], status="NXDOMAIN")
        self.assertEqual([(r["rcode"], r["answers"]) for it in (nx, null_ip, no_msg, allowed) for r in p.feed(it)],
                         [("NXDOMAIN", ["0.0.0.0"]), ("NOERROR", ["0.0.0.0"]), ("", ["0.0.0.0"]), ("NXDOMAIN", [])])

    def test_same_row_as_the_file_parser(self):
        """The API and querylog.json describe one lookup the same way (both are IP-only, synthetic uid)."""
        from test_ingest import dns_response
        line = json.dumps({"T": "2026-12-06T19:30:16.123456789-05:00", "QH": "www.example.org", "QT": "A", "QC": "IN",
                           "CP": "", "IP": "192.168.1.5", "Elapsed": 12345000, "Result": {},
                           "Answer": dns_response("www.example.org", 1, 0, [(5, "cdn.example.net"), (1, "93.184.216.34")])})
        it = adguard_item(dp.rfc3339_ns("2026-12-06T19:30:16.123456789-05:00"), elapsed="12.345", answer=[
            {"type": "CNAME", "value": "cdn.example.net.", "ttl": 60}, {"type": "A", "value": "93.184.216.34", "ttl": 60}],
            offset_min=-300)
        self.assertEqual(dp.AdGuardApi("adguard").feed(it), dp.AdGuardQueryLog("adguard").feed(line))


class TestPiholeParser(unittest.TestCase):
    def feed(self, **kw):
        return dp.PiholeApi("pihole").feed(pihole_item(1, 1765065016.539157, **kw))[0]

    def test_forwarded(self):
        r = self.feed()
        self.assertEqual((r["rcode"], r["answers"], r["qtype"], r["client_ip"]), ("NOERROR", [], "A", "::ffff:192.168.1.5"))
        self.assertEqual(r["ts"], dp.ts_str(1765065016.539157))
        self.assertAlmostEqual(r["rtt"], 0.019)

    def test_statuses(self):
        cases = {
            ("GRAVITY", "IP", None): ("NOERROR", ["0.0.0.0"]),          # NULL blocking mode answered 0.0.0.0
            ("REGEX", "NXDOMAIN", None): ("NXDOMAIN", ["0.0.0.0"]),
            ("DENYLIST", "NODATA", None): ("NOERROR", ["0.0.0.0"]),
            ("EXTERNAL_BLOCKED_NULL", "IP", None): ("NOERROR", ["0.0.0.0"]),
            ("SPECIAL_DOMAIN", "NXDOMAIN", None): ("NXDOMAIN", ["0.0.0.0"]),
            ("GRAVITY_CNAME", "IP", "Tracker.Example.net"): ("NOERROR", ["tracker.example.net", "0.0.0.0"]),
            ("CACHE", "CNAME", None): ("NOERROR", []),
            ("FORWARDED", "SERVFAIL", None): ("SERVFAIL", []),
            ("FORWARDED", "NXDOMAIN", None): ("NXDOMAIN", []),
            ("IN_PROGRESS", "UNKNOWN", None): ("", []),
        }
        for (status, reply, cname), want in cases.items():
            with self.subTest(status=status, reply=reply):
                r = self.feed(status=status, reply=reply, cname=cname)
                self.assertEqual((r["rcode"], r["answers"]), want)


class TestAdGuardSource(ApiCase):
    def fill(self, n, start_s, step_ms=200, prefix="h", **kw):
        base = ns_at(start_s)
        items = [adguard_item(base + i * step_ms * 10**6 + 123, name=f"{prefix}{i}.example", **kw) for i in range(n)]
        self.fake.adguard.extend(items)
        return items

    def test_pages_auth_and_mac_fill(self):
        self.fill(250, self.now - 900)                               # 250 lookups, 0.2 s apart
        self.run_source(self.adguard(page_size=40))
        rows = self.rows()
        self.assertEqual(sorted(r["query"] for r in rows), sorted(f"h{i}.example" for i in range(250)))
        self.assertTrue(all(r["client_mac"] == "aa:aa:aa:aa:aa:aa" and r["sensor"] == "adguard" for r in rows))
        pages = [q for p, q, _ in self.fake.requests if p == "/control/querylog"]
        self.assertGreater(len(pages), 6)                            # it really paged
        self.assertTrue(all(q["limit"] == "40" for q in pages))

    def test_same_nanosecond_across_a_page_break(self):
        t = ns_at(self.now - 600)
        self.fake.adguard.extend(adguard_item(t, name=f"same{i}.example") for i in range(7))
        self.fake.adguard.extend(adguard_item(t + 10**6 * (i + 1), name=f"after{i}.example") for i in range(5))
        self.run_source(self.adguard(page_size=4))                   # pages break inside the 7 equal timestamps
        self.assertEqual(sorted(r["query"] for r in self.rows()),
                         sorted([f"same{i}.example" for i in range(7)] + [f"after{i}.example" for i in range(5)]))

    def test_resume_never_reinserts(self):
        self.fill(30, self.now - 900, step_ms=1000)
        self.run_source(self.adguard(page_size=7))
        first = self.rows()
        self.assertEqual(len(first), 30)
        # Restart: ClickHouse says max(ts) is the newest stored row, exactly to the ms.
        newest = max(r["ts"] for r in first)
        self.cursor_ms = ts_ms(newest)
        self.assertEqual(ingest.ms_cut(self.cursor_ms), newest)
        boundary_ns = max(dp.rfc3339_ns(d["time"]) for d in self.fake.adguard)
        # More lookups arrive, one in the very same ms as the stored newest one.
        self.fake.adguard.append(adguard_item(boundary_ns + 1, name="same-ms-as-cursor.example"))
        self.fill(5, self.now - 300, prefix="later")
        self.inserts.clear()
        self.run_source(self.adguard(page_size=7))
        again = self.rows()
        self.assertEqual(len(again), 5)
        self.assertTrue(all(r["ts"] > newest for r in again), again)

    def test_recent_lookups_wait_for_the_lag(self):
        self.fill(3, self.now - 120, step_ms=1000)
        fresh = adguard_item(ns_at(time.time() - 2), name="fresh.example")
        self.fake.adguard.append(fresh)
        src = self.adguard()
        self.run_source(src)
        self.assertNotIn("fresh.example", [r["query"] for r in self.rows()])
        self.assertEqual(len(self.rows()), 3)
        # Later (pretend LAG has passed): picked up exactly once.
        orig = ingest.LAG_S
        ingest.LAG_S = -5
        try:
            self.run_source(src)
        finally:
            ingest.LAG_S = orig
        self.assertEqual([r["query"] for r in self.rows()].count("fresh.example"), 1)
        self.assertEqual(len(self.rows()), 4)

    def test_bad_password_is_an_error_not_a_crash(self):
        os.environ["NS_TEST_ADGUARD_PW"] = "wrong"
        self.fill(3, self.now - 600)
        src = self.adguard()
        with self.assertRaises(RuntimeError) as cm:
            src.step()
        self.assertIn("NS_TEST_ADGUARD_PW", str(cm.exception))
        self.assertNotIn("wrong", str(cm.exception))
        self.assertEqual(self.inserts, [])
        os.environ["NS_TEST_ADGUARD_PW"] = ADGUARD_PW               # fixed: the same source recovers
        self.run_source(src)
        self.assertEqual(len(self.rows()), 3)

    def test_missing_env_var(self):
        os.environ.pop("NS_TEST_ADGUARD_PW")
        with self.assertRaisesRegex(RuntimeError, "NS_TEST_ADGUARD_PW.*not set"):
            self.adguard().step()


class TestPiholeSource(ApiCase):
    def fill(self, n, start_s, step_s=0.25, first_id=1000, **kw):
        items = [pihole_item(first_id + i, round(start_s + i * step_s, 6), domain=f"p{i}.example", **kw) for i in range(n)]
        self.fake.pihole.extend(items)
        return items

    def test_login_paging_and_sid_header(self):
        self.fill(230, self.now - 900)
        self.run_source(self.pihole(page_size=50))
        self.assertEqual(sorted(r["query"] for r in self.rows()), sorted(f"p{i}.example" for i in range(230)))
        self.assertEqual(self.fake.logins, 1)
        gets = [(q, h) for p, q, h in self.fake.requests if p == "/api/queries"]
        # (urllib sends it as "X-ftl-sid"; HTTP header names are case-insensitive)
        self.assertTrue(gets and all({k.lower(): v for k, v in h.items()}.get("x-ftl-sid") == "sid1+abc=" for _, h in gets))
        self.assertTrue(any("cursor" in q and q["start"] != "0" for q, _ in gets))   # paged with a pinned cursor
        self.assertTrue(all("sid" not in json.dumps(q) for q, _ in gets))           # never in the URL

    def test_reauth_after_session_expiry(self):
        self.fill(10, self.now - 900)
        src = self.pihole()
        orig, ingest.LAG_S = ingest.LAG_S, 600     # first poll ends 10 min ago ...
        try:
            self.run_source(src)
        finally:
            ingest.LAG_S = orig                    # ... so the next one has a window to read
        self.fake.sids.clear()                                       # session timed out on the Pi-hole
        self.fill(10, self.now - 300, first_id=5000)
        log = io.StringIO()
        with contextlib.redirect_stderr(log):
            self.run_source(src)
        self.assertEqual(self.fake.logins, 2)
        self.assertEqual(len(self.rows()), 20)
        self.assertIn("logging in again", log.getvalue())
        self.assertNotIn("sid2", log.getvalue())

    def test_resume_never_reinserts(self):
        items = self.fill(40, self.now - 900, step_s=0.3)
        self.run_source(self.pihole(page_size=9))
        newest = max(r["ts"] for r in self.rows())
        self.cursor_ms = ts_ms(newest)
        self.assertEqual(ingest.ms_cut(self.cursor_ms), newest)
        last = max(items, key=lambda d: d["time"])
        # Later than the newest stored lookup but in the same millisecond (so the strict cursor must skip
        # it). A fixed +0.1 ms crossed into the next millisecond about one run in ten.
        same_ms = last["time"] + 0.0001
        while dp.ts_str(same_ms) != dp.ts_str(last["time"]):
            same_ms = last["time"] + (same_ms - last["time"]) / 2
        self.fake.pihole.append(pihole_item(9000, same_ms, domain="same-ms.example"))
        self.fill(4, self.now - 200, first_id=9100)
        self.inserts.clear()
        self.run_source(self.pihole(page_size=9))
        self.assertEqual(sorted(r["query"] for r in self.rows()), [f"p{i}.example" for i in range(4)])
        self.assertTrue(all(r["ts"] > newest for r in self.rows()))

    def test_blocked_and_cname_rows(self):
        self.fake.pihole.append(pihole_item(1, self.now - 600, domain="ads.example", status="GRAVITY", reply="IP"))
        self.fake.pihole.append(pihole_item(2, self.now - 599, domain="www.shop.example", status="GRAVITY_CNAME",
                                            reply="IP", cname="tracker.example.net"))
        self.run_source(self.pihole())
        self.assertEqual({r["query"]: r["answers"] for r in self.rows()},
                         {"ads.example": ["0.0.0.0"], "www.shop.example": ["tracker.example.net", "0.0.0.0"]})

    def test_wrong_password_backs_off_in_the_worker(self):
        """Through main(): the error is logged without the secret, the source backs off, nothing crashes."""
        self.fake.pihole_password = "the-real-one"
        self.fill(3, self.now - 600)
        cfg = [{"name": "pihole", "source": "pihole_api", "url": self.fake.url, "password_env": "NS_TEST_PIHOLE_PW"}]
        env = {"NETSIGHT_INGEST": json.dumps(cfg)}

        class Stop(Exception):
            pass

        def sleep(_):
            raise Stop
        orig_sleep = ingest.time.sleep
        ingest.time.sleep = sleep
        log = io.StringIO()
        try:
            with unittest.mock.patch.dict(os.environ, env), contextlib.redirect_stderr(log), self.assertRaises(Stop):
                ingest.main([])
        finally:
            ingest.time.sleep = orig_sleep
        out = log.getvalue()
        self.assertIn("Pi-hole login failed", out)
        self.assertIn("password incorrect", out)
        self.assertIn("retrying in 15s", out)
        self.assertNotIn(PIHOLE_PW, out)
        self.assertEqual(self.inserts, [])

    def test_no_password_configured_but_required(self):
        cfg = {"name": "pihole", "source": "pihole_api", "url": self.fake.url}
        ingest.validate([cfg])
        with self.assertRaisesRegex(RuntimeError, "set password_env"):
            ingest.PiholeApiSource(cfg).step()


class TestApiConfig(unittest.TestCase):
    def ok(self, **kw):
        cfg = {"name": "x", **kw}
        ingest.validate([cfg])
        return cfg

    def test_parser_is_implied(self):
        self.assertEqual(self.ok(source="adguard_api", url="http://a:3000")["parser"], "adguard_api")
        self.assertEqual(self.ok(source="pihole_api", url="https://pi.hole", password_env="PIHOLE_PW",
                                 verify_tls=False, interval=10, timeout=5, page_size=500)["parser"], "pihole_api")

    def test_rejects(self):
        bad = {
            "password in config": dict(source="pihole_api", url="http://p", password="hunter2"),
            "no url": dict(source="adguard_api"),
            "url with credentials": dict(source="adguard_api", url="http://u:p@a:3000", username="u", password_env="P"),
            "not http": dict(source="adguard_api", url="ftp://a"),
            "env name with a value": dict(source="pihole_api", url="http://p", password_env="hunter2!"),
            "adguard user without password": dict(source="adguard_api", url="http://a", username="u"),
            "adguard password without user": dict(source="adguard_api", url="http://a", password_env="P"),
            "pihole username": dict(source="pihole_api", url="http://p", username="admin", password_env="P"),
            "api parser on a file": dict(source="file", parser="adguard_api", path="/x"),
            "other parser on an api": dict(source="adguard_api", parser="adguard", url="http://a"),
            "page size": dict(source="pihole_api", url="http://p", page_size=0),
            "interval": dict(source="pihole_api", url="http://p", interval="30"),
            "verify_tls": dict(source="pihole_api", url="http://p", verify_tls="no"),
        }
        for why, kw in bad.items():
            with self.subTest(why), self.assertRaises(ValueError):
                ingest.validate([{"name": "x", **kw}])

    def test_api_keys_are_not_parser_options(self):
        src = ingest.SOURCES["pihole_api"](self.ok(source="pihole_api", url="http://p", password_env="P", timeout=3))
        self.assertEqual(src.parser.opts, {})


if __name__ == "__main__":
    unittest.main()


class TestReviewFixes(unittest.TestCase):
    def test_adguard_key_ignores_per_request_enrichment(self):
        a = {"time": "2026-12-07T01:02:03.123456789Z", "client": "192.168.1.5", "question": {"name": "x.example", "type": "A"},
             "status": "NOERROR", "reason": "NotFilteredNotFound", "answer": [], "client_info": {"name": ""}, "elapsedMs": "1.2"}
        b = dict(a, client_info={"name": "laptop", "whois": {}}, elapsedMs="1.3", upstream="9.9.9.9")
        self.assertEqual(ingest._adguard_key(a), ingest._adguard_key(b))
        self.assertNotEqual(ingest._adguard_key(a), ingest._adguard_key(dict(a, client="192.168.1.6")))

    def test_redirects_are_refused(self):
        import http.server
        import threading

        class R(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(302)
                self.send_header("Location", "http://elsewhere.invalid/x")
                self.end_headers()

            def log_message(self, *a):
                pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), R)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            cfg = {"name": "ag", "source": "adguard_api", "url": f"http://127.0.0.1:{srv.server_address[1]}"}
            ingest.validate([cfg])
            src = ingest.SOURCES["adguard_api"](cfg)
            with self.assertRaises(urllib.error.HTTPError) as cm:
                src.request("GET", "/control/querylog", headers={"Authorization": "Basic secret"})
            self.assertIn("redirected", str(cm.exception))
        finally:
            srv.shutdown()
