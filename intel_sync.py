"""Check what Netsight sees against threat intel and cache the verdicts in ClickHouse (netsight.intel).

The provider comes from site.toml [intel] (rendered to NETSIGHT_INTEL):
  none   do nothing (the default: no indicator leaves the network).
  cytr   the public cytr.io API: POST /v1/bulk {ips: [<=50]} / {domains: [<=20]} -> listed / verdict /
         reputation / feed_count. Public, no credentials. Polite: small batches, a pause between calls.
  lists  plain-text blocklists you choose (FireHOL netsets, abuse.ch, hosts files, adblock-style
         "||name^" lines), downloaded each run and matched locally: nothing about your traffic is sent.

Candidates: public IPv4 remotes from the last day of flows and DNS names looked up in the last day,
minus anything already checked in the last 24h (one re-check per day, matching cytr's daily snapshot).
stdlib only (stock python:3.12-slim).
"""
import bisect
import ipaddress
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

CH = os.environ.get("CH_URL", "http://clickhouse.netsight.svc.cluster.local:8123")
import chauth  # noqa: E402
import download  # noqa: E402
CLICKHOUSE = chauth.opener(CH)  # sends CH_USER/CH_PASSWORD; for ClickHouse requests only
MAX_PER_RUN = int(os.environ.get("MAX_PER_RUN", "6000"))
# Small batches + a fast timeout: large cold bulk calls used to crash cytr.io's Worker and stall ~60s. Now
# over-budget items come back as error "deferred" (skipped below, so they're retried next run instead
# of being cached as clean).
IP_BATCH, NAME_BATCH, TIMEOUT_S = 50, 20, 30
PAUSE_S = float(os.environ.get("PAUSE_SECONDS", "0.3"))
MAX_CALLS = int(os.environ.get("MAX_CALLS", "600"))   # per run, incl. deferred re-queues
MAX_LIST_BYTES = int(os.environ.get("MAX_LIST_BYTES", str(16 << 20)))   # fits the pod's 384Mi limit
UA = {"User-Agent": "netsight-intel-sync/1.0", "Content-Type": "application/json"}
PROVIDERS = ("none", "cytr", "lists")
VERDICTS = ("malicious", "suspicious")
# The intel_dict badge threshold is "malicious, or reputation >= 50": list hits are scored to pass it.
REPUTATION = {"malicious": 100, "suspicious": 50}

# Names that never leave the house or aren't real domains, plus the site's own LAN domains
# (NETSIGHT_LOCAL_DOMAINS, from site.toml via the netsight-site ConfigMap).
LOCAL_DOMAINS = [d.strip().strip(".").lower() for d in os.environ.get("NETSIGHT_LOCAL_DOMAINS", "").split(",") if d.strip()]
SKIP_SUFFIXES = (".local", ".arpa", ".lan", ".home", ".internal", ".localdomain") + tuple("." + d for d in LOCAL_DOMAINS)
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)[a-z0-9_]([a-z0-9_-]{0,62}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,62}[a-z0-9_])?)+$")
COMMENT_RE = re.compile(r"(^|\s)#.*$")


def _is_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def log(*a):
    print(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), *a, file=sys.stderr, flush=True)


def validate(cfg):
    """Raise ValueError unless cfg is a valid [intel] config. Shared with scripts/render_site.py."""
    if not isinstance(cfg, dict):
        raise ValueError("intel: must be a table")
    extra = set(cfg) - {"provider", "url", "dns_sensors", "lists"}
    if extra:
        raise ValueError(f"intel: unknown keys {sorted(extra)}")
    provider = cfg.get("provider", "none")
    if provider not in PROVIDERS:
        raise ValueError(f"intel.provider {provider!r}: use one of {', '.join(PROVIDERS)}")
    url = cfg.get("url", "")
    if not isinstance(url, str) or (url and not re.match(r"^https?://[^\s'\"]+$", url)):
        raise ValueError("intel.url must be an http(s) URL")
    sensors = cfg.get("dns_sensors", [])
    if not isinstance(sensors, list) or not all(isinstance(s, str) and s for s in sensors):
        raise ValueError("intel.dns_sensors must be a list of sensor names")
    lists = cfg.get("lists", [])
    if not isinstance(lists, list) or not all(isinstance(entry, dict) for entry in lists):
        raise ValueError("intel.lists: use [[intel.lists]] tables")
    names = set()
    for entry in lists:
        extra = set(entry) - {"name", "url", "verdict"}
        if extra:
            raise ValueError(f"intel list {entry.get('name')!r}: unknown keys {sorted(extra)}")
        name = entry.get("name")
        if not isinstance(name, str) or not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$", name):
            raise ValueError(f"intel list name {name!r}: letters, digits, . _ - only")
        if name in names:
            raise ValueError(f"intel list {name!r} is listed twice")
        names.add(name)
        if not isinstance(entry.get("url"), str) or not re.match(r"^(https?|file)://\S+$", entry["url"]):
            raise ValueError(f"intel list {name}: url must be http(s):// or file://")
        if entry.get("verdict", "malicious") not in VERDICTS:
            raise ValueError(f"intel list {name}: verdict must be one of {', '.join(VERDICTS)}")
    if provider == "lists" and not lists:
        raise ValueError("intel.provider = \"lists\" needs at least one [[intel.lists]] entry")
    return cfg


def load_config():
    raw = os.environ.get("NETSIGHT_INTEL")
    if raw is None:
        log("NETSIGHT_INTEL is unset (netsight-site ConfigMap missing?): threat intel is off")
        return {"provider": "none"}
    return validate(json.loads(raw or "{}"))


def urlopen_ch(req, timeout):
    """CLICKHOUSE.open that rides out a new pod's first moments: k3s admits a fresh pod through the
    clickhouse-ingress NetworkPolicy only shortly after it starts, and until then its connections are
    REJECTed ("Connection refused"). That killed the first pod of most runs. Verified 2026-11-20 with
    a probe pod: its first connect is refused, the next one 0.5s later succeeds."""
    for attempt in range(10):
        try:
            return CLICKHOUSE.open(req, timeout=timeout)
        except urllib.error.URLError as e:
            if not isinstance(e.reason, ConnectionRefusedError) or attempt == 9:
                raise
            time.sleep(1)


def ch(sql, data=None):
    q = urllib.parse.urlencode({"query": sql, "output_format_json_quote_64bit_integers": "0"})
    req = urllib.request.Request(f"{CH}/?{q}", data=data, method="POST" if data is not None else "GET")
    with urlopen_ch(req, timeout=300) as r:
        return r.read().decode()


def sql_str(s):
    return "'" + s.replace("\\", "\\\\").replace("'", "\\'") + "'"


def candidates(sensors=()):
    ips = ch("""
        SELECT DISTINCT rip FROM netsight.conn
        WHERE ts > now() - INTERVAL 1 DAY AND direction IN ('in', 'out') AND isIPv4String(rip)
          -- public unicast only: FireHOL L1 lists bogons, so private/multicast/CGNAT would "match"
          AND NOT (isIPAddressInRange(rip, '10.0.0.0/8') OR isIPAddressInRange(rip, '172.16.0.0/12')
                OR isIPAddressInRange(rip, '192.168.0.0/16') OR isIPAddressInRange(rip, '100.64.0.0/10')
                OR isIPAddressInRange(rip, '127.0.0.0/8') OR isIPAddressInRange(rip, '169.254.0.0/16')
                OR isIPAddressInRange(rip, '224.0.0.0/3') OR isIPAddressInRange(rip, '0.0.0.0/8'))
          AND rip NOT IN (SELECT indicator FROM netsight.intel WHERE kind = 'ip' AND checked > now() - INTERVAL 24 HOUR)
        FORMAT TSV""").split()
    sensor_sql = f"AND sensor IN ({', '.join(sql_str(s) for s in sensors)})" if sensors else ""
    names = ch(f"""
        SELECT DISTINCT lower(trimRight(query, '.')) AS q FROM netsight.dns_raw
        WHERE ts > now() - INTERVAL 1 DAY {sensor_sql} AND position(q, '.') > 0
          AND q NOT IN (SELECT indicator FROM netsight.intel WHERE kind = 'domain' AND checked > now() - INTERVAL 24 HOUR)
        FORMAT TSV""").split()
    names = [n for n in names if not n.endswith(SKIP_SUFFIXES) and not n.replace(".", "").isdigit()]
    return ips, names


def row(indicator, kind, now, listed=False, verdict="clean", reputation=0, feed_count=0, feeds=(), snapshot=""):
    return {"indicator": indicator, "kind": kind, "listed": listed, "verdict": verdict, "reputation": reputation,
            "feed_count": feed_count, "categories": [], "feeds": list(feeds), "max_confidence": 0,
            "snapshot": snapshot, "checked": now}


# ── cytr.io ─────────────────────────────────────────────────────────────────────────────────────

def cytr_call(base, path, body):
    req = urllib.request.Request(base + path, data=json.dumps(body).encode(), headers=UA, method="POST")
    for attempt in range(3):
        try:
            with download.urlopen(req, timeout=TIMEOUT_S) as r:
                return json.loads(r.read())
        except Exception as e:
            log(f"cytr {path} failed (attempt {attempt + 1}): {e}")
            time.sleep(2 * (attempt + 1))
    return None


def check_cytr(cfg, ips, names, now, save):
    base = (cfg.get("url") or os.environ.get("CYTR_URL") or "https://cytr.io").rstrip("/")
    rows, calls = [], 0
    batches = [("ips", ips[i:i + IP_BATCH]) for i in range(0, len(ips), IP_BATCH)] + \
              [("domains", names[i:i + NAME_BATCH]) for i in range(0, len(names), NAME_BATCH)]
    while batches:
        field, batch = batches.pop(0)
        res = cytr_call(base, "/v1/bulk", {field: batch})
        if not res:
            continue  # unchecked indicators are retried on the next run
        # cytr answers what fits in one request's storage-read budget and marks the rest
        # "deferred"; re-queue those (bounded by MAX_CALLS) instead of waiting 15 minutes.
        deferred = [it["indicator"] for it in res.get(field, []) if it.get("error") == "deferred"]
        calls += 1
        if deferred and calls < MAX_CALLS:
            batches.append((field, deferred))
        snap = res.get("snapshot", "")
        kind = "ip" if field == "ips" else "domain"
        for it in res.get(field, []):
            if it.get("error"):
                continue  # "deferred" (over cytr's per-request read budget) / "invalid": retried next run
            # Bulk results only. Per-indicator detail calls are the ones that stall on cytr.io, and
            # the Investigator drawer fetches feed names live from the browser when you open one.
            rows.append(row(it["indicator"], kind, now, bool(it.get("listed")), it.get("verdict", ""),
                            int(it.get("reputation") or 0), int(it.get("feed_count") or 0), snapshot=snap))
        time.sleep(PAUSE_S)
        if len(rows) >= 500:  # save progress: a run cut off by its deadline still keeps what it checked
            save(rows)
            rows = []
    save(rows)


# ── plain-text blocklists ───────────────────────────────────────────────────────────────────────

class Blocklist:
    """One list: IPv4 ranges (merged, for bisect) and domain names. IPv6 entries are ignored, like
    the candidates (cytr parity: IPv4 remotes only)."""

    def __init__(self, name, verdict="malicious"):
        self.name, self.verdict = name, verdict
        self.domains, self._nets = set(), []
        self.starts, self.ends = [], []

    def add_line(self, line):
        line = COMMENT_RE.sub("", line).strip()   # a '#' at the start or after a space starts a comment
        if not line or "#" in line or line.startswith(("!", ";", "[", "@@")):
            return   # '#' left inside a token = adblock cosmetic rule (example.org##.ad), not a block
        tokens = line.split()
        tok = tokens[0]
        if len(tokens) > 1 and _is_ip(tokens[0]):   # hosts-file format: "<any address> <name>"
            tok = tokens[1]
        if tok.startswith("||"):        # adblock "||example.com^", "||example.com$important"
            tok = re.split(r"[\^$/]", tok[2:], maxsplit=1)[0]
        tok = tok.strip().rstrip(".").lower()
        try:
            net = ipaddress.ip_network(tok, strict=False)
        except ValueError:
            if tok.startswith("*."):
                tok = tok[2:]
            if DOMAIN_RE.match(tok) and tok not in ("localhost", "localhost.localdomain"):
                self.domains.add(tok)
            return
        if net.version == 4:
            if net.prefixlen < 8:   # a stray 0.0.0.0/0 would flag the whole internet
                log(f"list {self.name}: skipped over-broad entry {net}")
                return
            self._nets.append((int(net.network_address), int(net.broadcast_address)))

    def finish(self):
        merged = []
        for lo, hi in sorted(self._nets):
            if merged and lo <= merged[-1][1] + 1:
                merged[-1][1] = max(merged[-1][1], hi)
            else:
                merged.append([lo, hi])
        self.starts, self.ends = [m[0] for m in merged], [m[1] for m in merged]
        self._nets = []
        return self

    def has_ip(self, ip):
        try:
            n = int(ipaddress.IPv4Address(ip))
        except ValueError:   # e.g. leading zeros: never let one odd value sink the whole run
            return False
        i = bisect.bisect_right(self.starts, n) - 1
        return i >= 0 and n <= self.ends[i]

    def has_domain(self, name):
        """The name itself or any parent domain (a list of evil.example also flags a.evil.example)."""
        parts = name.split(".")
        return any(".".join(parts[i:]) in self.domains for i in range(len(parts) - 1))


def fetch_list(entry):
    req = urllib.request.Request(entry["url"], headers={"User-Agent": UA["User-Agent"]})
    with download.urlopen(req, timeout=120) as r:
        data = r.read(MAX_LIST_BYTES + 1)
        length = r.headers.get("Content-Length")
    if len(data) > MAX_LIST_BYTES:
        raise ValueError(f"larger than {MAX_LIST_BYTES} bytes (MAX_LIST_BYTES)")
    if length and length.isdigit() and int(length) != len(data):
        raise ValueError(f"truncated download ({len(data)} of {length} bytes)")
    bl = Blocklist(entry["name"], entry.get("verdict", "malicious"))
    for line in data.decode("utf-8", "replace").splitlines():
        bl.add_line(line)
    bl.finish()
    # An error page served as 200, or an empty file, parses to nothing: treat it as a failure, or every
    # candidate would be cached as clean for 24h.
    if not bl.starts and not bl.domains:
        raise ValueError("no usable entries (error page or empty file?)")
    return bl


def match_lists(lists, ips, names, now, snapshot):
    rows = []
    for kind, values, test in (("ip", ips, Blocklist.has_ip), ("domain", names, Blocklist.has_domain)):
        for v in values:
            hits = [bl for bl in lists if test(bl, v)]
            if hits:
                verdict = "malicious" if any(bl.verdict == "malicious" for bl in hits) else "suspicious"
                rows.append(row(v, kind, now, True, verdict, REPUTATION[verdict], min(len(hits), 255),
                                [bl.name for bl in hits], snapshot))
            else:
                rows.append(row(v, kind, now, snapshot=snapshot))
    return rows


def check_lists(cfg, ips, names, now, save):
    lists = []
    for entry in cfg["lists"]:
        try:
            bl = fetch_list(entry)
        except Exception as e:  # never cache "clean" against a list we couldn't read
            log(f"list {entry['name']} failed: {e}; nothing cached this run")
            raise SystemExit(1)   # fail the Job so a dead list URL shows up in `kubectl get jobs`
        log(f"list {bl.name}: {len(bl.starts)} IPv4 ranges, {len(bl.domains)} domains")
        lists.append(bl)
    save(match_lists(lists, ips, names, now, time.strftime("%Y-%m-%d", time.gmtime())))


# ── main ────────────────────────────────────────────────────────────────────────────────────────

def flush(rows):
    for i in range(0, len(rows), 5000):
        chunk = rows[i:i + 5000]
        ch("INSERT INTO netsight.intel FORMAT JSONEachRow", data="\n".join(json.dumps(r) for r in chunk).encode())
        log(f"saved {len(chunk)}")


def main():
    cfg = load_config()
    provider = cfg.get("provider", "none")
    if provider == "none":
        log("threat intel is off (site.toml [intel] provider = \"none\"); nothing to do")
        return
    if "NETSIGHT_LOCAL_DOMAINS" not in os.environ:
        log("WARNING: NETSIGHT_LOCAL_DOMAINS is unset (netsight-site ConfigMap missing?); LAN hostnames may be checked")
    log(f"provider {provider}; never checked (local): {' '.join(SKIP_SUFFIXES)}")
    ips, names = candidates(cfg.get("dns_sensors", []))
    log(f"to check: {len(ips)} IPs, {len(names)} names")
    ips = ips[:MAX_PER_RUN]
    names = names[:max(0, MAX_PER_RUN - len(ips))]
    if not ips and not names:
        return
    now = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())
    flagged = []

    def save(rows):
        flagged.extend(r for r in rows if r["listed"] and r["verdict"] not in ("clean", ""))
        flush(rows)

    (check_cytr if provider == "cytr" else check_lists)(cfg, ips, names, now, save)
    ch("SYSTEM RELOAD DICTIONARY netsight.intel_dict", data=b"")
    log(f"done, flagged (non-clean) {len(flagged)}")


if __name__ == "__main__":
    main()
