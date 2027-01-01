"""Netsight ingest worker: DNS, IP->MAC and other sensor data from any configured source into ClickHouse.

Configured by NETSIGHT_INGEST: a JSON list rendered from site.toml [[ingest]] (scripts/render_site.py).
Each entry is a source feeding a parser (dns_parsers.py):

    {"name": "netsight_dns", "source": "loki", "parser": "zeek_dns"}          # Loki, {logtype="<name>"}
    {"name": "pihole", "source": "file", "parser": "pihole", "path": "/logs/pihole.log", "tz": "Europe/Berlin"}
    {"name": "leases", "source": "snapshot", "parser": "dnsmasq_leases", "path": "/data/dnsmasq.leases"}
    {"name": "adguard", "source": "adguard_api", "url": "http://adguard:3000", "username": "netsight",
     "password_env": "ADGUARD_PASSWORD"}
    {"name": "pihole", "source": "pihole_api", "url": "http://pi.hole", "password_env": "PIHOLE_PASSWORD"}

  name       stored as dns_raw.sensor (and the AppID tables' sensor); also the default Loki logtype
  source     loki         read [cursor, now - lag) from Loki with `selector` (default {logtype="<name>"}); `lag`
                          (seconds, default LAG_SECONDS) for logs whose lines arrive dated well in the past
             file         tail a log file (follows rotation); path "-" reads stdin (for trying it out locally)
             snapshot     re-read a whole file every `interval` seconds (default 300), e.g. a DHCP leases file
             adguard_api  poll AdGuard Home's GET /control/querylog every `interval` s (default 30); basic auth
             pihole_api   poll Pi-hole v6's GET /api/queries every `interval` s (default 30); session auth
  parser     see dns_parsers.PARSERS; parser-specific options (tz, hold) pass through. API sources imply
             theirs (adguard_api / pihole_api).
  API keys   url (the web UI's base URL, http[s]://host[:port]), username (AdGuard), password_env (the NAME of an env var
             holding the password; never the password itself), verify_tls (default true), timeout
             (seconds per request, default 30), page_size (entries per request, default 1000)

Without NETSIGHT_INGEST, the old loki2ch setting LOGTYPES (comma list of Loki logtypes) still works.

Resume: for DNS the cursor is max(ts) in dns_raw for that sensor, so restarts need no state file; rows
at the boundary are re-read and collapse (dns_raw is a ReplacingMergeTree; sources without an id get a
stable synthetic uid). DNS rows without a MAC get one from netsight.ip_device (hostmap + DHCP leases).
File and API sources go further and drop rows at or before the cursor's millisecond (dns_1d_mv counts at
insert, so a re-inserted row would be counted twice). API sources read only entries older than LAG, so
a lookup still being answered (or logged late) is never skipped by a cursor that already moved past it.

    python3 ingest.py                       # the worker loop
    python3 ingest.py --check               # parse the config and exit

stdlib only (runs on stock python:3.12-slim).
"""
import argparse
import base64
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from dns_parsers import MAX_AHEAD_S, PARSERS, ns_rfc3339, rfc3339_ns, ts_str

LOKI = os.environ.get("LOKI_URL", "http://loki-gateway.monitoring.svc.cluster.local")
CH = os.environ.get("CH_URL", "http://clickhouse.netsight.svc.cluster.local:8123")
import chauth  # noqa: E402
CLICKHOUSE = chauth.opener(CH)  # sends CH_USER/CH_PASSWORD; for ClickHouse requests only
BACKFILL_HOURS = float(os.environ.get("BACKFILL_HOURS", "1"))
LAG_S = float(os.environ.get("LAG_SECONDS", "45"))
PAGE = int(os.environ.get("PAGE_LIMIT", "5000"))
IDLE_S = float(os.environ.get("IDLE_SECONDS", "15"))
MAX_WINDOW_S = float(os.environ.get("MAX_WINDOW_SECONDS", "3600"))
TABLES = {"dns": "netsight.dns_raw", "hostmap": "netsight.hostmap_raw", "appid": "netsight.appid_raw",
          "appstats": "netsight.appid_stats", "tls": "netsight.tls_raw", "ssh": "netsight.ssh_raw",
          "x509": "netsight.x509_raw", "proto": "netsight.proto_crypto_raw"}
# Tables with millisecond row times whose daily rollup counts at insert: the file source drops rows at or
# before its cursor. (A Loki source still re-reads a few boundary rows after a restart or a full page, which
# collapse in the raw table but are counted again by the rollup, as for DNS.)
EXACT_TABLES = {"dns", "tls", "ssh", "x509", "proto"}
# Resume cursor per table: epoch ms of the newest row this source stored. Rows further ahead than the parsers
# accept (stored before they checked) are left out.
STORED = f"ts <= now() + INTERVAL {MAX_AHEAD_S} SECOND"
CURSORS = {
    "dns": "SELECT toUnixTimestamp64Milli(max(ts)) FROM netsight.dns_raw WHERE sensor = {s:String} AND " + STORED,
    "hostmap": "SELECT toUnixTimestamp(max(ts)) * 1000 FROM netsight.hostmap_raw WHERE " + STORED,
    "appid": "SELECT toUnixTimestamp64Milli(max(ts)) FROM netsight.appid_raw WHERE sensor = {s:String} AND " + STORED,
    "appstats": "SELECT toUnixTimestamp(max(ts)) * 1000 FROM netsight.appid_stats WHERE sensor = {s:String} AND " + STORED,
    "tls": "SELECT toUnixTimestamp64Milli(max(ts)) FROM netsight.tls_raw WHERE sensor = {s:String} AND " + STORED,
    "ssh": "SELECT toUnixTimestamp64Milli(max(ts)) FROM netsight.ssh_raw WHERE sensor = {s:String} AND " + STORED,
    "x509": "SELECT toUnixTimestamp64Milli(max(ts)) FROM netsight.x509_raw WHERE sensor = {s:String} AND " + STORED,
    "proto": "SELECT toUnixTimestamp64Milli(max(ts)) FROM netsight.proto_crypto_raw WHERE sensor = {s:String} AND " + STORED,
}


def log(*a):
    print(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), *a, file=sys.stderr, flush=True)


def http(url, data=None, timeout=60, opener=None):
    req = urllib.request.Request(url, data=data, method="POST" if data is not None else "GET")
    with (opener.open if opener else urllib.request.urlopen)(req, timeout=timeout) as r:
        return r.read()


def ch_query(sql, params=None):
    q = {"query": sql}
    q.update({f"param_{k}": v for k, v in (params or {}).items()})
    return http(f"{CH}/?" + urllib.parse.urlencode(q), opener=CLICKHOUSE).decode().strip()


# ClickHouse error codes that are about a value in the data: it couldn't be parsed as the column's type.
VALUE_ERRORS = {6, 25, 26, 27, 38, 41, 69, 72, 117, 467, 675, 676}
TOO_MANY_PARTITIONS = 252   # rows of more than 100 different days in one insert


def refused_code(e):
    """ClickHouse's error code if it refused the rows themselves, else None (not reachable, restarting, login,
    limits, an error from a proxy, ...)."""
    code = e.headers.get("X-ClickHouse-Exception-Code") if isinstance(e, urllib.error.HTTPError) and e.headers else None
    code = int(code) if code and code.isdigit() else None
    return code if code in VALUE_ERRORS or code == TOO_MANY_PARTITIONS else None


def ch_insert(table, rows, part=False):
    """Insert, waiting for ClickHouse if it is away. When it refuses the rows, insert them in halves, down to the
    row it can't take, which is logged and skipped. (A refused insert stores nothing, so no row goes in twice.)
    `part`: a half; tries for about an hour, since a retry by the source would repeat the half already stored."""
    q = urllib.parse.urlencode({
        "query": f"INSERT INTO {table} FORMAT JSONEachRow",
        "input_format_skip_unknown_fields": 1,
        "date_time_input_format": "best_effort",
    })
    # "replace": JSON can carry half of a surrogate pair, which UTF-8 and ClickHouse can't.
    body = "\n".join(json.dumps(r, separators=(",", ":"), ensure_ascii=False) for r in rows).encode("utf-8", "replace")
    for attempt in range(60 if part else 10):
        try:
            http(f"{CH}/?{q}", data=body, timeout=120, opener=CLICKHOUSE)
            return
        except Exception as e:  # ClickHouse restarting etc. — back off, never drop silently
            code = refused_code(e)
            if code and len(rows) > 1:
                ch_insert(table, rows[:len(rows) // 2], True)
                ch_insert(table, rows[len(rows) // 2:], True)
                return
            if code in VALUE_ERRORS:
                log(f"insert {table}: skipped a row ClickHouse can't store (code {code}): {str(rows[0])[:500]}")
                return
            log(f"insert {table} failed (attempt {attempt + 1}): {e}")
            time.sleep(min(60, 2 ** attempt))
    raise RuntimeError(f"insert into {table} failed after retries")


def fill_macs(rows):
    """Rows without a MAC (AdGuard/Pi-hole DNS, Zeek TLS/SSH lines the forwarder could not tie to a device):
    MAC from netsight.ip_device, in one query."""
    ips = sorted({r["client_ip"] for r in rows if not r["client_mac"]})
    if not ips:
        return rows
    try:
        out = ch_query("SELECT ip, dictGetOrDefault('netsight.ip_device', 'mac', tuple(toIPv6(ip)), '') "
                       "FROM (SELECT arrayJoin({ips:Array(String)}) AS ip) FORMAT TabSeparated",
                       {"ips": "[" + ",".join("'" + i + "'" for i in ips) + "]"})
    except Exception as e:  # better a row without a MAC than no row
        log(f"MAC lookup failed: {e}")
        return rows
    macs = dict(line.split("\t", 1) for line in out.splitlines() if "\t" in line)
    for r in rows:
        if not r["client_mac"]:
            r["client_mac"] = macs.get(r["client_ip"], "")
    return rows


def insert(parser, rows):
    if not rows:
        return
    if parser.fill_mac and parser.table in ("dns", "tls", "ssh", "proto"):
        rows = fill_macs(rows)
    ch_insert(TABLES[parser.table], rows)


# ── sources ───────────────────────────────────────────────────────────────────────────────────

def ms_cut(ms):
    """Integer epoch ms -> the ts string dns_row() writes, for exact comparison with rows' ts."""
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(ms // 1000)) + f".{ms % 1000:03d}"


# Keys the sources consume; everything else in an [[ingest]] entry is a parser option.
SOURCE_KEYS = {"name", "source", "parser", "path", "selector", "interval", "url", "username", "password_env",
               "verify_tls", "timeout", "page_size", "lag"}


class Source:
    def __init__(self, cfg):
        self.cfg = cfg
        self.name = cfg["name"]
        opts = {k: v for k, v in cfg.items() if k not in SOURCE_KEYS}
        self.parser = PARSERS[cfg["parser"]](self.name, **opts)

    def step(self):
        """Do one unit of work; return True if there may be more right away."""
        raise NotImplementedError

    def _parse(self, lines):
        rows = []
        for line in lines:
            try:
                rows.extend(self.parser.feed(line))
            except Exception as e:
                log(f"{self.name}: skip unparseable line: {e}")
        return rows

    def cursor(self):
        """Epoch seconds already stored for this source (None = ClickHouse not reachable yet)."""
        try:
            ms = int(ch_query(CURSORS[self.parser.table], {"s": self.name}) or 0)
        except Exception as e:
            log(f"{self.name}: cursor query failed ({e}); waiting for ClickHouse")
            return None
        return time.time() - BACKFILL_HOURS * 3600 if ms <= 0 else ms / 1000.0


class LokiSource(Source):
    """Same contract as the old loki2ch: forward pages over [cursor, now - LAG)."""

    def __init__(self, cfg):
        super().__init__(cfg)
        self.selector = cfg.get("selector") or '{logtype="%s"}' % self.name
        # How far behind now to read. A Loki source never looks back, so a line the forwarder dates with an
        # older record time than the cursor is skipped: Zeek writes a QUIC connection's ssl.log line when the
        # connection ends (minutes after its ts), and SMB / SNMP lines come late too. Such sources set `lag`.
        self.lag = float(cfg.get("lag", LAG_S))
        self.pos = None

    def pull(self, start, end):
        params = urllib.parse.urlencode({"query": self.selector, "start": str(int(start * 1e9)),
                                         "end": str(int(end * 1e9)), "limit": PAGE, "direction": "forward"})
        body = json.loads(http(f"{LOKI}/loki/api/v1/query_range?{params}", timeout=120))
        rows, last, n = [], start, 0
        for stream in body.get("data", {}).get("result", []):
            for ts_ns, line in stream.get("values", []):
                n += 1
                last = max(last, int(ts_ns) / 1e9)
                try:
                    rows.extend(self.parser.feed(line))
                except Exception as e:
                    log(f"{self.name}: skip unparseable line: {e}")
        rows.extend(self.parser.flush())
        return rows, last, n >= PAGE

    def step(self):
        if self.pos is None:
            self.pos = self.cursor()
            if self.pos is None:
                return False
            # Rows can be dated ahead. Nothing newer than now - lag was ever read, so that is the latest start.
            self.pos = min(self.pos, time.time() - self.lag)
            log(f"{self.name}: resuming from {ts_str(self.pos)}")
        start = self.pos
        end = min(time.time() - self.lag, start + MAX_WINDOW_S)
        if end <= start:
            return False
        try:
            rows, last, full = self.pull(start, end)
        except Exception as e:
            log(f"{self.name}: loki query failed: {e}")
            return False
        insert(self.parser, rows)
        # Full page: resume at the last timestamp seen (boundary rows dedupe in ClickHouse); otherwise the
        # whole window is done. (+1ms guard so a page of one timestamp can't loop forever.)
        self.pos = max(last, start + 0.001) if full else end
        if rows:
            log(f"{self.name}: +{len(rows)} rows, cursor {ts_str(self.pos)}")
        return full or end < time.time() - self.lag - 1


class FileSource(Source):
    """Tail a log file, following rotation (inode change or truncation). Lines older than what's already
    stored (the cursor) are skipped, so a restart re-reads the file without duplicating."""

    MAX_LINES = 20000

    def __init__(self, cfg):
        super().__init__(cfg)
        self.path = cfg["path"]
        self.fh, self.inode, self.since = None, None, None
        self.buf = ""
        self.unsent = []  # rows read and parsed but not stored yet (ClickHouse down): sent before reading on

    def _send(self, rows):
        """Insert, keeping the rows if it fails: the file position has already moved past them."""
        self.unsent.extend(rows)
        insert(self.parser, self.unsent)
        n, self.unsent = len(self.unsent), []
        return n

    def _open(self):
        if self.path == "-":
            self.fh = sys.stdin
            return True
        try:
            fh = open(self.path, encoding="utf-8", errors="replace")
        except OSError as e:
            log(f"{self.name}: can't open {self.path}: {e}")
            return False
        self.fh, self.inode = fh, os.fstat(fh.fileno()).st_ino
        return True

    def close(self):
        if self.fh is not None and self.fh is not sys.stdin:
            self.fh.close()
        self.fh = None

    def _rotated(self):
        if self.path == "-":
            return False
        try:
            st = os.stat(self.path)
        except OSError:
            return False
        return st.st_ino != self.inode or st.st_size < self.fh.tell()

    def step(self):
        if self.since is None:
            self.since = self.cursor() if self.parser.table != "hostmap" else 0.0
            if self.since is None:
                return False
            self.since = round(self.since * 1000) / 1000  # whole ms, as stored
        if self.unsent:
            self._send([])
        if self.fh is None and not self._open():
            return False
        lines = []
        while len(lines) < self.MAX_LINES:
            chunk = self.fh.readline()
            if not chunk:
                break
            self.buf += chunk
            if self.buf.endswith("\n"):
                lines.append(self.buf)
                self.buf = ""
        rows = self._parse(lines)
        more = len(lines) >= self.MAX_LINES
        if not more:  # caught up
            if self.path == "-" and not lines and not self.buf:
                self._send(self._new(self.parser.flush()))
                raise EOFError
            # Finish only queries old enough that their reply would have been logged by now; a full
            # flush here would store answer-less rows for replies a few ms behind the query.
            rows.extend(self.parser.expire(time.time()))
            if self._rotated():
                log(f"{self.name}: {self.path} rotated; reopening")
                if self.buf:  # the old file's last line had no newline: it's complete now
                    rows.extend(self._parse([self.buf]))
                    self.buf = ""
                self.close()
        n = self._send(self._new(rows))
        if n:
            log(f"{self.name}: +{n} rows")
        return more

    def _new(self, rows):
        """Drop rows already stored. DNS, TLS, SSH, x509: strictly after the cursor, since a re-inserted row
        would collapse in the raw table but be counted twice by its daily rollup. AppID: from the cursor on,
        since rows sharing the newest timestamp (a whole stats period) may be only partly stored; re-inserts
        there collapse."""
        if self.parser.table == "hostmap":
            return rows
        cut = ms_cut(round(self.since * 1000))  # exact: ts_str() truncates, and a float can land 1 ms low
        if self.parser.table in EXACT_TABLES:
            return [r for r in rows if r["ts"] > cut]
        cut = cut[:19]  # appid_stats ts is whole seconds
        return [r for r in rows if r["ts"] >= cut]


class SnapshotSource(Source):
    """Re-read a whole file every `interval` seconds (DHCP leases, ARP dumps)."""

    def __init__(self, cfg):
        super().__init__(cfg)
        self.path = cfg["path"]
        self.interval = float(cfg.get("interval", 300))
        self.next = 0.0

    def step(self):
        if time.time() < self.next:
            return False
        self.next = time.time() + self.interval
        try:
            with open(self.path, encoding="utf-8", errors="replace") as fh:
                rows = self._parse(fh)
        except OSError as e:
            log(f"{self.name}: can't read {self.path}: {e}")
            return False
        insert(self.parser, rows)
        log(f"{self.name}: snapshot {len(rows)} rows")
        return False


class ApiSource(Source):
    """Poll a DNS blocker's HTTP query-log API every `interval` seconds.

    Each poll reads the window (cursor, now - LAG] in exact milliseconds, all of it, then inserts it in one
    go. A failed poll is simply repeated (nothing moved), and a restart resumes after max(ts) in dns_raw for
    this name, so a row is never inserted twice (dns_1d_mv would count it twice). The LAG keeps lookups
    that are still being answered (Pi-hole fills in status/reply when the answer arrives; AdGuard logs a
    query when it is done, under its start time) out of the window until they're final.
    """

    DEFAULT_INTERVAL = 30.0
    # A window is fetched whole before its one insert, so keep it small enough to fit in the pod's memory
    # on a busy network while backfilling (the file/Loki sources use MAX_WINDOW_SECONDS).
    WINDOW_S = float(os.environ.get("API_WINDOW_SECONDS", "600"))

    def __init__(self, cfg):
        super().__init__(cfg)
        self.url = cfg["url"].rstrip("/")
        self.interval = float(cfg.get("interval", self.DEFAULT_INTERVAL))
        self.timeout = float(cfg.get("timeout", 30))
        self.page_size = int(cfg.get("page_size", 1000))
        self.tls = None if cfg.get("verify_tls", True) else ssl._create_unverified_context()
        # Never follow redirects: urllib would re-send Authorization / X-FTL-SID to wherever they point.
        self.opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=self.tls))
        self.since = None   # int epoch ms: every row at or before this ms is stored
        self.next = 0.0
        if cfg.get("password_env") and self.url.startswith("http://"):
            log(f"{self.name}: WARNING: sending the password over plain http to {urllib.parse.urlsplit(self.url).hostname}")

    def password(self):
        """The secret, read from the env var named by password_env (None if none is configured)."""
        env = self.cfg.get("password_env")
        if not env:
            return None
        pw = os.environ.get(env)
        if pw is None:
            raise RuntimeError(f"environment variable {env} (password_env) is not set")
        return pw

    def request(self, method, path, query=None, body=None, headers=None):
        url = self.url + path + ("?" + urllib.parse.urlencode(query) if query else "")
        hdrs = {"Accept": "application/json", **(headers or {})}
        data = None
        if body is not None:
            data, hdrs["Content-Type"] = json.dumps(body).encode(), "application/json"
        req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
        with self.opener.open(req, timeout=self.timeout) as r:
            raw = r.read()
        return json.loads(raw) if raw.strip() else None

    def fetch(self, lo, hi):
        """Raw API entries covering at least (lo, hi] ms (more is fine: the window is cut exactly here)."""
        raise NotImplementedError

    def step(self):
        if time.time() < self.next:
            return False
        if self.since is None:
            c = self.cursor()
            if c is None:
                return False
            self.since = round(min(c, time.time() - LAG_S) * 1000)   # as LokiSource: rows can be dated ahead
            log(f"{self.name}: resuming after {ms_cut(self.since)}")
        hi = min(int((time.time() - LAG_S) * 1000), self.since + int(self.WINDOW_S * 1000))
        self.next = time.time() + self.interval   # also after a failure (the worker's backoff comes on top)
        if hi <= self.since:
            return False
        items = self.fetch(self.since, hi)
        lo_cut, hi_cut = ms_cut(self.since), ms_cut(hi)
        rows = []
        for item in items:
            try:
                rows.extend(self.parser.feed(item))
            except Exception as e:
                log(f"{self.name}: skip unparseable entry: {e!r}")
        rows = [r for r in rows if lo_cut < r["ts"] <= hi_cut]
        # One window can list an entry twice (AdGuard reads its memory buffer and its file separately, and
        # a flush in between shows the same entry in both); dns_raw collapses by uid, so do the same here,
        # before the insert that dns_1d_mv counts.
        rows = list({r["uid"]: r for r in rows}.values())
        insert(self.parser, rows)
        self.since = hi
        if rows:
            log(f"{self.name}: +{len(rows)} rows, cursor {hi_cut}")
        behind = hi < (time.time() - LAG_S - self.interval) * 1000   # backfilling: next window right away
        if behind:
            self.next = 0.0
        return behind


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f"redirected (to {urllib.parse.urlsplit(newurl).netloc}); "
                                     "set the final URL in site.toml", headers, fp)


def _adguard_key(it):
    """What identifies an AdGuard log entry across two requests. Not client_info, rules, upstream or
    elapsed: AdGuard fills client_info in per request, so whole-entry JSON can differ between pages."""
    q = it.get("question") or {}
    return json.dumps([it.get("time"), it.get("client"), it.get("client_id"), q.get("name"), q.get("type"),
                       q.get("class"), it.get("status"), it.get("reason"), it.get("answer")], sort_keys=True, default=str)


def _http_error_message(e):
    """The API's own message from an HTTPError body (Pi-hole/AdGuard JSON or text), shortened."""
    try:
        raw = e.read(2000).decode("utf-8", "replace")
    except Exception:
        return ""
    try:
        d = json.loads(raw)
        msg = (d.get("error") or {}).get("message") or (d.get("session") or {}).get("message") or ""
    except (ValueError, AttributeError):
        msg = raw
    return " ".join(str(msg).split())[:200]


class AdGuardApiSource(ApiSource):
    """AdGuard Home: GET /control/querylog?limit=N&older_than=<RFC3339Nano>, newest first, HTTP basic auth.

    older_than is strict, so each next page asks for older_than = oldest + 1ns and skips the entries it
    already has from that nanosecond: entries sharing a timestamp across a page break are not lost. A page
    made up entirely of that one nanosecond pages on with `offset` (which AdGuard applies after older_than)."""

    def headers(self):
        user = self.cfg.get("username")
        if not user:
            return {}
        token = base64.b64encode(f"{user}:{self.password() or ''}".encode()).decode()
        return {"Authorization": "Basic " + token}

    def fetch(self, lo, hi):
        floor_ns = (lo - 1000) * 10**6           # 1 s of slack below the window; the cut is exact later
        older, offset, items, boundary = (hi + 1000) * 10**6, 0, [], set()
        headers = self.headers()
        while True:
            q = {"limit": self.page_size, "older_than": ns_rfc3339(older)}
            if offset:
                q["offset"] = offset
            try:
                page = self.request("GET", "/control/querylog", q, headers=headers)
            except urllib.error.HTTPError as e:
                if e.code in (401, 403):
                    raise RuntimeError(f"AdGuard Home refused the login (HTTP {e.code}): check username and "
                                       f"{self.cfg.get('password_env') or 'password_env'}") from None
                raise
            raw = (page or {}).get("data") or []
            data = []
            for it in raw:   # one odd entry is skipped, not allowed to stall the source forever
                try:
                    it["_ns"] = rfc3339_ns(it["time"])
                    data.append(it)
                except Exception as e:
                    log(f"{self.name}: skip entry without a usable time: {e!r}")
            keyed = [(_adguard_key(it), it) for it in data]
            items.extend(it for k, it in keyed if k not in boundary)
            if len(raw) < self.page_size:
                return items
            if not data:
                return items
            times = [it["_ns"] for it in data]
            oldest = min(times)
            if oldest < floor_ns:
                return items
            at_oldest = {k for (k, _), t in zip(keyed, times) if t == oldest}
            if oldest + 1 == older:    # the whole page is that one nanosecond: page on through it by offset
                offset, boundary = offset + len(data), boundary | at_oldest
            else:
                older, offset, boundary = oldest + 1, 0, at_oldest


class PiholeApiSource(ApiSource):
    """Pi-hole v6: GET /api/queries?from=&until=&length=&start=&cursor= with session auth (POST /api/auth
    {"password"} -> session.sid, sent as X-FTL-SID). The session is kept and renewed by use; on a 401 it
    logs in again once. Paging pins `cursor` (the newest id at the first page) and moves `start`."""

    def __init__(self, cfg):
        super().__init__(cfg)
        self.sid = None   # None = not logged in; "" = this Pi-hole needs no login

    def login(self):
        pw = self.password()
        if pw is None:
            raise RuntimeError("Pi-hole asked for a login (HTTP 401): set password_env")
        try:
            resp = self.request("POST", "/api/auth", body={"password": pw})
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"Pi-hole login failed (HTTP {e.code}): {_http_error_message(e) or e.reason}") from None
        session = (resp or {}).get("session") or {}
        if not session.get("valid"):
            raise RuntimeError(f"Pi-hole login failed: {session.get('message') or 'session not valid'}")
        self.sid = session.get("sid") or ""
        log(f"{self.name}: logged in to Pi-hole")

    def api(self, path, query):
        for attempt in (0, 1):
            if self.sid is None:
                if self.cfg.get("password_env"):
                    self.login()
                else:
                    self.sid = ""
            try:
                return self.request("GET", path, query, headers={"X-FTL-SID": self.sid} if self.sid else {})
            except urllib.error.HTTPError as e:
                if e.code != 401:
                    raise
                if attempt or not self.cfg.get("password_env"):
                    self.sid = None
                    raise RuntimeError("Pi-hole refused the session (HTTP 401)" +
                                       ("" if self.cfg.get("password_env") else ": set password_env")) from None
                log(f"{self.name}: Pi-hole session expired; logging in again")
                self.sid = None

    def fetch(self, lo, hi):
        q = {"from": f"{lo / 1000 - 1:.3f}", "until": f"{hi / 1000 + 1:.3f}", "length": self.page_size}
        items, start, cursor = [], 0, None
        while True:
            page = self.api("/api/queries", dict(q, start=start, **({"cursor": cursor} if cursor is not None else {})))
            data = (page or {}).get("queries") or []
            items.extend(data)
            if cursor is None:
                cursor = (page or {}).get("cursor")
            if len(data) < self.page_size or cursor is None:
                return items
            start += len(data)


SOURCES = {"loki": LokiSource, "file": FileSource, "snapshot": SnapshotSource,
           "adguard_api": AdGuardApiSource, "pihole_api": PiholeApiSource}
API_SOURCES = {"adguard_api", "pihole_api"}   # each implies the parser of the same name
ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def load_config(env=None):
    env = os.environ if env is None else env
    raw = env.get("NETSIGHT_INGEST", "").strip()
    if raw:
        cfgs = json.loads(raw)
    elif env.get("LOGTYPES", "").strip():  # loki2ch compatibility
        cfgs = [{"name": lt, "source": "loki", "parser": "net_hostmap" if lt.endswith("_hostmap") else "zeek_dns"}
                for lt in (s.strip() for s in env["LOGTYPES"].split(",")) if lt]
    else:
        raise ValueError("no sources: set NETSIGHT_INGEST (site.toml [[ingest]]) or LOGTYPES")
    validate(cfgs)
    return cfgs


def validate(cfgs):
    if not isinstance(cfgs, list) or not cfgs:
        raise ValueError("ingest: need at least one source")
    names = set()
    for c in cfgs:
        if not isinstance(c, dict) or not isinstance(c.get("name"), str) or not c["name"]:
            raise ValueError(f"ingest entry needs a name: {c!r}")
        if c["name"] in names:
            raise ValueError(f"ingest: name {c['name']!r} is used twice")
        names.add(c["name"])
        if c.get("source") not in SOURCES:
            raise ValueError(f"ingest {c['name']}: source must be one of {sorted(SOURCES)}")
        if c["source"] in API_SOURCES:
            c.setdefault("parser", c["source"])   # the API decides the format; the parser is implied
        if c.get("parser") not in PARSERS:
            raise ValueError(f"ingest {c['name']}: parser must be one of {sorted(PARSERS)}")
        if (c["source"] in API_SOURCES or c["parser"] in API_SOURCES) and c["source"] != c["parser"]:
            api = c["source"] if c["source"] in API_SOURCES else c["parser"]
            raise ValueError(f"ingest {c['name']}: the {api} parser only works with source = \"{api}\" "
                             "(leave parser out)")
        if c["source"] in API_SOURCES:
            _validate_api(c)
        lag = c.get("lag")
        if lag is not None and (c["source"] != "loki" or isinstance(lag, bool) or not isinstance(lag, (int, float))
                                or not 0 < lag <= 86400):
            raise ValueError(f"ingest {c['name']}: lag is for loki sources: seconds, more than 0 and at most 86400")
        if c["source"] in ("file", "snapshot") and not c.get("path"):
            raise ValueError(f"ingest {c['name']}: a {c['source']} source needs a path")
        if c["source"] == "snapshot" and PARSERS[c["parser"]].table != "hostmap":
            raise ValueError(f"ingest {c['name']}: snapshot re-reads the whole file, so it only suits "
                             "IP->MAC parsers (a DNS log would be re-counted every interval); use source = \"file\"")


def _validate_api(c):
    where = f"ingest {c['name']}"
    if "password" in c:
        raise ValueError(f"{where}: don't put the password in the config; set password_env to the NAME of an "
                         "environment variable that holds it (e.g. from a Secret)")
    url = c.get("url")
    if not isinstance(url, str) or not re.match(r"^https?://[^\s/?#@]+(/[^\s?#]*)?$", url):
        raise ValueError(f"{where}: a {c['source']} source needs url = \"http(s)://host[:port]\" (no credentials in it)")
    env = c.get("password_env")
    if env is not None and not (isinstance(env, str) and ENV_NAME_RE.match(env)):
        raise ValueError(f"{where}: password_env must be an environment variable NAME like ADGUARD_PASSWORD")
    user = c.get("username")
    if user is not None and not (isinstance(user, str) and user and ":" not in user):
        raise ValueError(f"{where}: username must be a non-empty string without ':'")
    if c["source"] == "adguard_api" and bool(user) != bool(env):
        raise ValueError(f"{where}: AdGuard Home needs both username and password_env (or neither, if its "
                         "web UI has no login)")
    if c["source"] == "pihole_api" and user is not None:
        raise ValueError(f"{where}: Pi-hole logs in with a password only; drop username")
    for k in ("interval", "timeout"):
        v = c.get(k)
        if v is not None and (isinstance(v, bool) or not isinstance(v, (int, float)) or v <= 0):
            raise ValueError(f"{where}: {k} must be a positive number of seconds")
    ps = c.get("page_size")
    if ps is not None and (isinstance(ps, bool) or not isinstance(ps, int) or not 1 <= ps <= 10000):
        raise ValueError(f"{where}: page_size must be an integer from 1 to 10000")
    if not isinstance(c.get("verify_tls", True), bool):
        raise ValueError(f"{where}: verify_tls must be true or false")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Netsight ingest worker")
    ap.add_argument("--check", action="store_true", help="validate NETSIGHT_INGEST and exit")
    a = ap.parse_args(argv)
    cfgs = load_config()
    sources = [SOURCES[c["source"]](c) for c in cfgs]
    log("ingest: " + ", ".join(f"{s.name} ({s.cfg['source']}/{s.cfg['parser']})" for s in sources) + f" ch={CH}")
    if a.check:
        return 0
    backoff = {}  # name -> (next try, delay): a failing source must not stall the others
    while True:
        busy = False
        for s in list(sources):
            nxt, delay = backoff.get(s.name, (0.0, 0.0))
            if time.time() < nxt:
                continue
            try:
                busy = s.step() or busy
                backoff.pop(s.name, None)
            except EOFError:
                log(f"{s.name}: end of input")
                sources.remove(s)
            except Exception as e:
                delay = min(600.0, max(15.0, delay * 2))
                backoff[s.name] = (time.time() + delay, delay)
                log(f"{s.name}: failed ({e!r}); retrying in {delay:.0f}s")
        if not sources:
            return 0
        if not busy:
            time.sleep(IDLE_S)


if __name__ == "__main__":
    sys.exit(main())
