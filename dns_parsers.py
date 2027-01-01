"""Parsers: turn one source's lines into Netsight rows (dns_raw, hostmap_raw, the Snort AppID tables, or
the Zeek TLS/SSH/certificate tables).

Each parser is a class with:
    table      "dns" (-> netsight.dns_raw), "hostmap" (-> netsight.hostmap_raw), "appid" (-> netsight.appid_raw),
               "appstats" (-> netsight.appid_stats), "tls" (-> netsight.tls_raw), "ssh" (-> netsight.ssh_raw),
               "x509" (-> netsight.x509_raw) or "proto" (-> netsight.proto_crypto_raw)
    feed(line) -> list of rows (may be empty: stateful parsers wait for the reply); the HTTP API parsers
                  (adguard_api, pihole_api) take one decoded JSON item (a dict) instead of a line
    flush()    -> rows still pending (called when a source goes quiet, and before exit)
Rows are dicts in ClickHouse JSONEachRow shape. A DNS row with client_mac '' gets its MAC filled in
by the worker from netsight.ip_device (hostmap / DHCP leases) before insert.

Blocked lookups: blockers that log "blocked" without an address answer (AdGuard, Pi-hole in NXDOMAIN
or NODATA mode) are recorded with the answer 0.0.0.0, so put "0.0.0.0" in site.toml
dns.sinkhole_answers (pfBlockerNG users list their DNSBL VIP instead).

stdlib only.
"""
import base64
import hashlib
import ipaddress
import json
import re
import struct
import time
from datetime import datetime, timedelta, timezone

MDNS_PORTS = {5353, 5355}  # mDNS / LLMNR: local multicast chatter, not resolver lookups
BLOCKED_ANSWER = "0.0.0.0"
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
QTYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV",
          64: "SVCB", 65: "HTTPS"}


def as_v6(ip):
    """An address as ClickHouse's IPv6 type takes it ('' -> ::). ValueError if it isn't one."""
    if not ip:
        return "::"
    ip = ip.split("%")[0]   # fe80::1%eth0: the column has no room for the zone
    ipaddress.ip_address(ip)
    return ip if ":" in ip else "::ffff:" + ip


def ts_str(epoch):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(epoch)) + f".{int((epoch % 1) * 1000):03d}"


# How far ahead of now a record's time may be. A day, so that a sensor set to the wrong time zone keeps its data.
# ingest.py's resume cursor uses the same limit: a stored row it left out would be read and counted again.
MAX_AHEAD_S = 86400


def row_ts(epoch):
    """ts_str() for a record's own time. ValueError unless it is a real time, at most MAX_AHEAD_S ahead of now."""
    if not 0 < epoch < time.time() + MAX_AHEAD_S:
        raise ValueError(f"ts {epoch} out of range")
    return ts_str(epoch)


def synth_uid(*parts):
    """Stable id for sources without one, so a re-read line collapses in dns_raw (ReplacingMergeTree)."""
    return "N" + hashlib.blake2b("\x1f".join(map(str, parts)).encode("utf-8", "replace"), digest_size=9).hexdigest()


def dns_row(ts, client_ip, query, qtype, rcode, answers, sensor, *, uid=None, trans_id=0, client_mac="",
            client_host="", server_ip="", proto="udp", rejected=False, rtt=0.0):
    query = (query or "").lower().rstrip(".")
    return {
        "ts": row_ts(ts), "uid": uid or synth_uid(sensor, f"{ts:.3f}", client_ip, query, qtype),
        "trans_id": int(trans_id), "client_ip": as_v6(client_ip), "client_mac": (client_mac or "").lower(),
        "client_host": client_host or "", "server_ip": as_v6(server_ip), "proto": proto, "query": query,
        "qtype": qtype, "rcode": rcode, "answers": [str(a) for a in answers], "rejected": bool(rejected),
        "rtt": float(rtt), "sensor": sensor,
    }


class Parser:
    table = "dns"
    # True for IP-only sources: the worker fills client_mac from netsight.ip_device. Zeek rows carry
    # their own MAC and are inserted as-is (a filled guess would also feed back into ip_seen).
    fill_mac = False

    def __init__(self, sensor, **opts):
        self.sensor = sensor
        self.opts = opts

    def feed(self, line):
        raise NotImplementedError

    def flush(self):
        return []

    def expire(self, now):
        """Rows for queries that have waited long enough by wall-clock `now` (a tailed log that's caught up)."""
        return []


# ── Zeek ──────────────────────────────────────────────────────────────────────────────────────

class ZeekDNS(Parser):
    """Zeek dns.log as JSON (one object per line), optionally enriched by the log forwarder with
    id.orig_h_mac / id.orig_h_host, and by netsight-dns.zeek with orig_l2_addr."""

    def feed(self, line):
        d = json.loads(line)
        if int(d.get("id.resp_p") or 53) in MDNS_PORTS:
            return []
        # orig_l2_addr = the frame's source MAC as Zeek saw it on the trunk (netsight-dns.zeek). It is
        # exact even for rotating IPv6 privacy addresses; the forwarder's hostmap MAC is the fallback.
        mac = d.get("orig_l2_addr") or d.get("id.orig_h_mac") or ""
        return [{
            "ts": row_ts(float(d.get("ts", 0))),
            "uid": d.get("uid", ""),
            "trans_id": _u(d.get("trans_id"), 65535),
            "client_ip": as_v6(d.get("id.orig_h", "")),
            "client_mac": mac.lower(),
            "client_host": d.get("id.orig_h_host") or "",
            "server_ip": as_v6(d.get("id.resp_h", "")),
            "proto": d.get("proto", ""),
            "query": (d.get("query") or "").lower().rstrip("."),
            "qtype": d.get("qtype_name") or str(d.get("qtype", "")),
            "rcode": d.get("rcode_name") or "",
            "answers": [str(a) for a in (d.get("answers") or [])],
            "rejected": bool(d.get("rejected", False)),
            "rtt": float(d.get("rtt") or 0.0),
            "sensor": self.sensor,
        }]


def _zeek_ts(d):
    return row_ts(float(d.get("ts") or 0))


def _zeek_client(d):
    """Client address, MAC and name of a Zeek connection log line. The MAC comes from orig_l2_addr (a site
    script) or the forwarder's id.orig_h_mac enrichment; blank ones are filled from ip_device on insert."""
    return {"client_ip": as_v6(d.get("id.orig_h", "")),
            "client_mac": str(d.get("orig_l2_addr") or d.get("id.orig_h_mac") or "").lower(),
            "client_host": str(d.get("id.orig_h_host") or ""),
            "server_ip": as_v6(d.get("id.resp_h", "")),
            "server_port": _u(d.get("id.resp_p"), 65535)}


def _s(v, n=200):
    return str(v if v is not None else "")[:n]


class ZeekSSL(Parser):
    """Zeek ssl.log as JSON: the negotiated TLS version, cipher suite and key-exchange group of each
    TLS/DTLS connection, with the server name the client asked for. Optional fields from Zeek packages are
    kept when present: ja3/ja4 (client fingerprints) and ja3s. cert_chain_fps (TLS <= 1.2; 1.3 encrypts
    the certificate) links to x509.log's fingerprint."""
    table = "tls"
    fill_mac = True

    def feed(self, line):
        d = json.loads(line)
        if not d.get("uid"):
            return []
        fps = d.get("cert_chain_fps") or []
        return [{"ts": _zeek_ts(d), "uid": _s(d["uid"], 64), **_zeek_client(d),
                 "version": _s(d.get("version"), 20), "cipher": _s(d.get("cipher"), 100),
                 "curve": _s(d.get("curve"), 50), "server_name": _s(d.get("server_name"), 255).lower().rstrip("."),
                 "next_protocol": _s(d.get("next_protocol"), 50), "resumed": bool(d.get("resumed")),
                 "established": bool(d.get("established")), "history": _s(d.get("ssl_history"), 50),
                 "cert_fp": _s(fps[0] if isinstance(fps, list) and fps else "", 128),
                 "ja3": _s(d.get("ja3"), 64), "ja4": _s(d.get("ja4"), 64), "ja3s": _s(d.get("ja3s"), 64),
                 "transport": _s(d.get("transport"), 8), "sensor": self.sensor}]


class ZeekSSH(Parser):
    """Zeek ssh.log as JSON: the algorithms each SSH connection negotiated (key exchange, cipher, MAC,
    host key) and both sides' software versions."""
    table = "ssh"
    fill_mac = True

    def feed(self, line):
        d = json.loads(line)
        if not d.get("uid"):
            return []
        ok = d.get("auth_success")
        return [{"ts": _zeek_ts(d), "uid": _s(d["uid"], 64), **_zeek_client(d),
                 "version": _u(d.get("version"), 255), "client": _s(d.get("client")), "server": _s(d.get("server")),
                 "kex_alg": _s(d.get("kex_alg"), 100), "cipher_alg": _s(d.get("cipher_alg"), 100),
                 "mac_alg": _s(d.get("mac_alg"), 100), "host_key_alg": _s(d.get("host_key_alg"), 100),
                 "compression_alg": _s(d.get("compression_alg"), 50),
                 "auth_success": -1 if ok is None else int(bool(ok)), "direction": _s(d.get("direction"), 20),
                 "sensor": self.sensor}]


class ZeekX509(Parser):
    """Zeek x509.log as JSON: one line per certificate Zeek saw (in TLS 1.2 and older handshakes), keyed by
    fingerprint (ssl.log's cert_chain_fps)."""
    table = "x509"

    def feed(self, line):
        d = json.loads(line)
        fp = d.get("fingerprint")
        if not fp:
            return []

        def t(k):
            v = d.get(k)
            return ts_str(min(max(float(v), 0), 4e9 - 1))[:19] if isinstance(v, (int, float)) else "1970-01-01 00:00:00"
        san = d.get("san.dns") or []
        return [{"ts": _zeek_ts(d), "fingerprint": _s(fp, 128),
                 "subject": _s(d.get("certificate.subject"), 500), "issuer": _s(d.get("certificate.issuer"), 500),
                 "key_alg": _s(d.get("certificate.key_alg"), 50), "key_type": _s(d.get("certificate.key_type"), 20),
                 "key_length": _u(d.get("certificate.key_length"), 2**32 - 1),
                 "sig_alg": _s(d.get("certificate.sig_alg"), 100), "curve": _s(d.get("certificate.curve"), 50),
                 "not_before": t("certificate.not_valid_before"), "not_after": t("certificate.not_valid_after"),
                 "san_dns": [_s(x, 255) for x in san][:50] if isinstance(san, list) else [],
                 "is_ca": bool(d.get("basic_constraints.ca")), "host_cert": bool(d.get("host_cert", True)),
                 "sensor": self.sensor}]


def _ok(v):
    """Zeek's success field -> 1 / 0, or -1 when not logged."""
    return -1 if v is None else int(bool(v))


class _ZeekProto(Parser):
    """Other protocols whose crypto Netsight grades, one row per connection into netsight.proto_crypto_raw:
    protocol, version, algo (cipher or encryption), detail, ok (success: 1 / 0 / -1 unknown). Only these
    fields are read: user names, host names, cookies and SNMP community strings in the line are ignored
    (ship the sanitized netsight_*.log copies anyway, so they never leave the sensor)."""
    table = "proto"
    fill_mac = True
    protocol = ""

    def fields(self, d):
        raise NotImplementedError

    def feed(self, line):
        d = json.loads(line)
        if not d.get("uid"):
            return []
        version, algo, detail, ok = self.fields(d)
        return [{"ts": _zeek_ts(d), "uid": _s(d["uid"], 64), **_zeek_client(d), "protocol": self.protocol,
                 "version": _s(version, 30), "algo": _s(algo, 60), "detail": _s(detail, 60), "ok": ok,
                 "sensor": self.sensor}]


class ZeekSMB(_ZeekProto):
    """netsight_smb.log from a small Zeek script (README, "Other protocols"): dialect ("SMB1" ... "3.1.1", "2+" when the
    negotiation wasn't seen), encrypted, signed."""
    protocol = "smb"

    def fields(self, d):
        return (d.get("dialect") or "", "encrypted" if d.get("encrypted") else "plaintext",
                "signed" if d.get("signed") else "unsigned", -1)


class ZeekKerberos(_ZeekProto):
    """kerberos.log (or its sanitized copy): request type (AS/TGS) and the ticket's cipher, e.g.
    aes256-cts-hmac-sha1-96 or rc4-hmac. The client principal is never read."""
    protocol = "kerberos"

    def fields(self, d):
        return d.get("request_type") or "", d.get("cipher") or "", d.get("error_msg") or "", _ok(d.get("success"))


class ZeekNTLM(_ZeekProto):
    """ntlm.log (or its sanitized copy): that NTLM authentication happened, and whether it succeeded. User,
    host and domain names are never read."""
    protocol = "ntlm"

    def fields(self, d):
        return "", "", "", _ok(d.get("success"))


RDP_FAILURES = {"SSL_REQUIRED_BY_SERVER", "SSL_NOT_ALLOWED_BY_SERVER", "SSL_CERT_NOT_ON_SERVER", "INCONSISTENT_FLAGS",
                "HYBRID_REQUIRED_BY_SERVER", "SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER"}


class ZeekRDP(_ZeekProto):
    """rdp.log (or its sanitized copy): security protocol (RDP = no TLS; SSL, HYBRID = CredSSP, ...), encryption
    level and method. The cookie (a user name) and client name are never read."""
    protocol = "rdp"

    def fields(self, d):
        # result is "Success" or "encrypted" (switched to TLS) when it worked, a failure code when the server
        # refused the security protocol; anything else stays unknown.
        result = str(d.get("result") or "")
        ok = 1 if result.lower() in ("success", "encrypted") else 0 if result.upper() in RDP_FAILURES else -1
        return d.get("security_protocol") or "", d.get("encryption_method") or "", d.get("encryption_level") or "", ok


class ZeekSNMP(_ZeekProto):
    """snmp.log (or its sanitized copy): the version ("1", "2c", "3"). The community string is never read."""
    protocol = "snmp"

    def fields(self, d):
        return str(d.get("version") or ""), "", "", -1


class NetHostmap(Parser):
    """net-hostmap snapshot lines from pfSense: {"ts", "ip", "mac", "host"}."""
    table = "hostmap"

    def feed(self, line):
        d = json.loads(line)
        if not d.get("ip") or not d.get("mac"):
            return []
        return [{"ts": row_ts(float(d.get("ts", 0)))[:19], "ip": as_v6(d["ip"]), "mac": d["mac"].lower(),
                 "host": d.get("host") or ""}]


# ── AdGuard Home ──────────────────────────────────────────────────────────────────────────────

def _read_name(msg, off, depth=0):
    """DNS wire-format name at off -> (name, offset after it). Follows compression pointers."""
    labels = []
    while True:
        if off >= len(msg) or depth > 20:
            raise ValueError("bad name")
        n = msg[off]
        if n == 0:
            return ".".join(labels), off + 1
        if n & 0xC0 == 0xC0:
            ptr = struct.unpack_from("!H", msg, off)[0] & 0x3FFF
            name, _ = _read_name(msg, ptr, depth + 1)
            return ".".join(labels + ([name] if name else [])), off + 2
        labels.append(msg[off + 1:off + 1 + n].decode("ascii", "replace"))
        off += 1 + n


def parse_dns_message(msg):
    """Wire-format DNS response -> (rcode name, answers). Answers like Zeek's: A/AAAA as addresses,
    CNAME targets as names."""
    if len(msg) < 12:
        raise ValueError("short DNS message")
    _, flags, qd, an = struct.unpack_from("!HHHH", msg, 0)
    off = 12
    for _ in range(qd):
        _, off = _read_name(msg, off)
        off += 4
    answers = []
    for _ in range(an):
        _, off = _read_name(msg, off)
        rtype, _, _, rdlen = struct.unpack_from("!HHIH", msg, off)
        off += 10
        rdata = msg[off:off + rdlen]
        if rtype == 1 and rdlen == 4:
            answers.append(str(ipaddress.IPv4Address(rdata)))
        elif rtype == 28 and rdlen == 16:
            answers.append(str(ipaddress.IPv6Address(rdata)))
        elif rtype == 5:
            answers.append(_read_name(msg, off)[0])
        off += rdlen
    return RCODES.get(flags & 0xF, str(flags & 0xF)), answers


def parse_rfc3339(s):
    """AdGuard's timestamps carry nanoseconds; datetime.fromisoformat takes at most microseconds."""
    m = re.match(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?(Z|[+-]\d\d:\d\d)$", s)
    if not m:
        raise ValueError(f"bad timestamp {s!r}")
    tz = "+00:00" if m.group(3) == "Z" else m.group(3)
    frac = (m.group(2) or "0")[:6].ljust(6, "0")
    return datetime.fromisoformat(f"{m.group(1)}.{frac}{tz}").timestamp()


class AdGuardQueryLog(Parser):
    """AdGuard Home querylog.json: one JSON object per line (T, QH, QT, IP, CP, Answer, Result, Elapsed)."""
    fill_mac = True

    PROTOS = {"": "udp", "doh": "tcp", "dot": "tcp", "doq": "udp", "dnscrypt": "udp"}

    def feed(self, line):
        d = json.loads(line)
        rcode, answers = "", []
        if d.get("Answer"):
            try:
                rcode, answers = parse_dns_message(base64.b64decode(d["Answer"]))
            except (ValueError, struct.error):
                pass
        if (d.get("Result") or {}).get("IsFiltered") and not any(_is_ip(a) for a in answers):
            answers.append(BLOCKED_ANSWER)
        return [dns_row(parse_rfc3339(d["T"]), d.get("IP", ""), d.get("QH", ""), d.get("QT", ""), rcode,
                        answers, self.sensor, proto=self.PROTOS.get(d.get("CP", ""), "udp"),
                        rtt=float(d.get("Elapsed") or 0) / 1e9)]


def rfc3339_ns(s):
    """RFC 3339 timestamp -> integer epoch nanoseconds (exact, for paging the AdGuard API)."""
    m = re.match(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?(Z|[+-]\d\d:\d\d)$", s)
    if not m:
        raise ValueError(f"bad timestamp {s!r}")
    tz = "+00:00" if m.group(3) == "Z" else m.group(3)
    whole = int(datetime.fromisoformat(m.group(1) + tz).timestamp())
    return whole * 10**9 + int((m.group(2) or "0")[:9].ljust(9, "0"))


def ns_rfc3339(ns):
    """Integer epoch nanoseconds -> RFC 3339 in UTC with all nine digits (Go's time.RFC3339Nano parses it)."""
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(ns // 10**9)) + f".{ns % 10**9:09d}Z"


class AdGuardApi(Parser):
    """One entry of AdGuard Home's GET /control/querylog (openapi.yaml QueryLogItem). Unlike querylog.json,
    the API has already decoded the answer: answer = [{type, value, ttl}], question = {name, type},
    status = rcode name (absent without an answer), reason = FilteringReason, elapsedMs = string."""
    fill_mac = True

    def feed(self, line):
        d = json.loads(line) if isinstance(line, str) else line
        answers = []
        for a in d.get("answer") or []:
            t, v = a.get("type"), str(a.get("value") or "").strip()
            if t in ("A", "AAAA") and _is_ip(v):
                answers.append(v)
            elif t == "CNAME" and v:
                answers.append(v.lower().rstrip("."))
        if str(d.get("reason") or "").startswith("Filtered") and not any(_is_ip(a) for a in answers):
            answers.append(BLOCKED_ANSWER)
        q = d.get("question") or {}
        try:
            rtt = float(d.get("elapsedMs") or 0) / 1000
        except ValueError:
            rtt = 0.0
        return [dns_row(parse_rfc3339(d["time"]), d.get("client") or "", q.get("name", ""), q.get("type", ""),
                        d.get("status") or "", answers, self.sensor,
                        proto=AdGuardQueryLog.PROTOS.get(d.get("client_proto") or "", "udp"), rtt=rtt)]


# Pi-hole v6 FTL query statuses that mean "blocked" (FTL src/datastructure.c is_blocked()).
PIHOLE_BLOCKED = {"GRAVITY", "REGEX", "DENYLIST", "EXTERNAL_BLOCKED_IP", "EXTERNAL_BLOCKED_NULL",
                  "EXTERNAL_BLOCKED_NXRA", "EXTERNAL_BLOCKED_EDE15", "GRAVITY_CNAME", "REGEX_CNAME",
                  "DENYLIST_CNAME", "DBBUSY", "SPECIAL_DOMAIN"}
# FTL reply types that are DNS rcodes; the rest (IP, CNAME, NODATA, DOMAIN, ...) answered NOERROR.
PIHOLE_RCODES = {"NXDOMAIN": "NXDOMAIN", "SERVFAIL": "SERVFAIL", "REFUSED": "REFUSED", "NOTIMP": "NOTIMP"}


class PiholeApi(Parser):
    """One entry of Pi-hole v6's GET /api/queries (FTL specs/queries.yaml). The API reports what happened
    (status, reply type) but not the answer records, so allowed lookups have no answers; blocked ones get
    0.0.0.0, preceded by the blocked CNAME target (`cname`, set for *_CNAME statuses)."""
    fill_mac = True

    def feed(self, line):
        d = json.loads(line) if isinstance(line, str) else line
        status = d.get("status") or ""
        reply = d.get("reply") or {}
        rtype = reply.get("type") or ""
        answers = []
        if status in PIHOLE_BLOCKED:
            if d.get("cname"):
                answers.append(str(d["cname"]).lower().rstrip("."))
            answers.append(BLOCKED_ANSWER)
        rcode = PIHOLE_RCODES.get(rtype, "" if rtype in ("", "UNKNOWN", "NONE") else "NOERROR")
        return [dns_row(float(d["time"]), (d.get("client") or {}).get("ip") or "", d.get("domain", ""),
                        d.get("type") or "", rcode, answers, self.sensor, rtt=float(reply.get("time") or 0))]


def _is_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


# ── dnsmasq / Pi-hole ─────────────────────────────────────────────────────────────────────────

# "Dec  6 19:30:01 [host ]dnsmasq[123]: [1234 192.168.1.5/53211 ]query[A] example.com from 192.168.1.5"
# Pi-hole's pihole.log uses the same format (its FTL is a dnsmasq fork); v6 may drop the program tag.
DNSMASQ_RE = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2} \d\d:\d\d:\d\d)(?:\s+[^\s:]+){0,2}:\s+"
                        r"(?:(?P<serial>\d+) (?P<src>\S+) )?(?P<msg>.+)$")
QUERY_RE = re.compile(r"^query\[(?P<qtype>[A-Z0-9]+)\] (?P<name>\S+) from (?P<client>\S+)$")
# reply/cached/blocked/config/hosts lines: "<what> <name> is <value>"
RESULT_RE = re.compile(r"^(?P<what>.+?) (?P<name>\S+) is (?P<value>\S+)$")
BLOCK_WORDS = ("blocked", "blacklisted", "denied", "special domain")


def _family(value):
    try:
        return "A" if ipaddress.ip_address(value).version == 4 else "AAAA"
    except ValueError:
        return None


class Dnsmasq(Parser):
    """dnsmasq / Pi-hole query log (log-queries; log-queries=extra adds a serial for exact matching).

    Without serials, replies carry only the name, so they're matched to pending queries by name and address
    family: a device's back-to-back A and AAAA lookups each get their own answers. Two clients asking for the
    same name at once can't be told apart (dnsmasq logs one reply); use log-queries=extra for exact matching.
    A query is finished when log time moves `hold` seconds past it (or wall time, for a caught-up tail), or
    on flush(). Options: tz (IANA zone of the log's timestamps; default UTC), hold (seconds, default 5).
    """
    fill_mac = True

    def __init__(self, sensor, tz="UTC", hold=5, **opts):
        super().__init__(sensor, **opts)
        if tz == "UTC":
            self.tz = timezone.utc
        else:
            from zoneinfo import ZoneInfo  # needs tzdata on the box
            self.tz = ZoneInfo(tz)
        self.hold = float(hold)
        self.pending = []    # query states, oldest first
        self.by_serial = {}
        self.last = None     # the query the last result line went to (multi-line replies, CNAME chains)
        self.now = 0.0
        self.seq = 0         # line counter: orders queries against reply blocks

    def _ts(self, text, now=None):
        now = now or datetime.now(self.tz)
        t = datetime.strptime(f"{now.year} {' '.join(text.split())}", "%Y %b %d %H:%M:%S").replace(tzinfo=self.tz)
        if t > now + timedelta(seconds=MAX_AHEAD_S):  # syslog has no year: December lines read in January
            t = t.replace(year=t.year - 1)
        return t.astimezone(timezone.utc).timestamp()

    def _finish(self, st):
        self.pending = [p for p in self.pending if p is not st]  # identity: two queries can look equal
        if st.get("serial") is not None:
            self.by_serial.pop(st["serial"], None)
        if self.last is st:
            self.last = None
        answers = st["cnames"] + st["answers"]
        if st["blocked"] and not any(_is_ip(a) for a in answers):
            answers = answers + [BLOCKED_ANSWER]
        return dns_row(st["ts"], st["client"], st["name"], st["qtype"], st["rcode"] or "NOERROR", answers,
                       self.sensor)

    def _expire(self, now=None):
        now = self.now if now is None else now
        return [self._finish(st) for st in list(self.pending) if now - st["ts"] > self.hold]

    def expire(self, now):
        return self._expire(now)

    @staticmethod
    def _fits(st, fam):
        return fam is None or st["qtype"] not in ("A", "AAAA") or st["qtype"] == fam

    def _match(self, name, value):
        fam, last = _family(value), self.last
        fresh = [st for st in self.pending if st["name"] == name and not st["results"] and self._fits(st, fam)]
        if last is not None:
            # A query asked after the last reply block began owns this line (a repeat or cached lookup),
            # not that earlier block.
            newer = [st for st in fresh if st["seq"] > last["first_result"]]
            if newer:
                return newer[0]
            # The CNAME target line, under its own name (unless that name is itself an unanswered query).
            if last["cname_open"] and self._fits(last, fam) and not fresh:
                return last
            # Same reply block: more records for a name this query already resolved. A fresh <CNAME>/rcode
            # line for the query name itself starts the next query's block instead.
            restart = name == last["name"] and last["results"] and fam is None
            if name in last["names"] and self._fits(last, fam) and not restart:
                return last
        if fresh:
            return fresh[0]
        for st in self.pending:
            if name in st["names"] and self._fits(st, fam):
                return st
        return None

    def feed(self, line):
        m = DNSMASQ_RE.match(line.rstrip("\n"))
        if not m:
            return []
        self.now = max(self.now, self._ts(m.group("ts")))
        self.seq += 1
        out = self._expire()
        msg, serial = m.group("msg"), m.group("serial")
        q = QUERY_RE.match(msg)
        if q:
            if not _is_ip(q.group("client")):
                return out   # not raised: `out` holds other lookups that just finished
            if serial is not None and serial in self.by_serial:   # serial reused: the old one is over
                out.append(self._finish(self.by_serial[serial]))
            name = q.group("name").lower()
            st = {"ts": self.now, "client": q.group("client"), "name": name, "qtype": q.group("qtype"),
                  "rcode": "", "answers": [], "cnames": [], "blocked": False, "names": {name},
                  "cname_open": False, "results": False, "serial": serial, "seq": self.seq, "first_result": 0}
            self.pending.append(st)
            if serial is not None:
                self.by_serial[serial] = st
            return out
        r = RESULT_RE.match(msg)
        if not r or r.group("what").startswith(("forwarded", "validation")):
            return out
        name, value, what = r.group("name").lower(), r.group("value"), r.group("what")
        st = self.by_serial.get(serial) if serial is not None else self._match(name, value)
        if st is None:
            return out
        self.last = st
        if not st["results"]:
            st["results"], st["first_result"] = True, self.seq
        if name not in st["names"]:
            st["names"].add(name)
            st["cnames"].append(name)   # Zeek-style: CNAME targets are listed as answers too
        st["cname_open"] = value == "<CNAME>"
        if any(w in what for w in BLOCK_WORDS):
            st["blocked"] = True
        if value in ("NXDOMAIN", "SERVFAIL", "REFUSED"):
            st["rcode"] = value
        elif _is_ip(value):
            st["answers"].append(value)
        return out

    def flush(self):
        return [self._finish(st) for st in list(self.pending)]


class DnsmasqLeases(Parser):
    """dnsmasq / Pi-hole DHCP leases file (a snapshot): '<expiry> <mac> <ip> <hostname|*> <client-id>'."""
    table = "hostmap"

    def feed(self, line):
        parts = line.split()
        if len(parts) < 4 or not re.match(r"^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$", parts[1]):
            return []
        try:
            ipaddress.ip_address(parts[2])
        except ValueError:
            return []
        return [{"ts": ts_str(time.time())[:19], "ip": as_v6(parts[2]), "mac": parts[1].lower(),
                 "host": "" if parts[3] == "*" else parts[3]}]


# ── Snort OpenAppID ───────────────────────────────────────────────────────────────────────────
# Lines a converter on the router writes from Snort 2's binary logs (see the README's "Snort OpenAppID").

# The names goflow2 writes into flows_raw.proto, so a join on the 5-tuple can include the protocol.
IP_PROTOS = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 58: "IPv6-ICMP"}
_PROTO_NAMES = {"ICMPV6": "IPv6-ICMP", "IPV6-ICMP": "IPv6-ICMP"}
_KV = re.compile(r'(\w+)="([^"]*)"')


def _proto(p):
    """Protocol number or name -> the name flows_raw uses (TCP, UDP...)."""
    s = str(p if p is not None else "").strip()
    return IP_PROTOS.get(int(s), s) if s.isdigit() else _PROTO_NAMES.get(s.upper(), s.upper())


def _u(v, top):
    """An unsigned value that ClickHouse will take: one out-of-range number would make it refuse the
    whole batch, and the source would then retry that batch forever."""
    n = int(v or 0)
    if not 0 <= n <= top:
        raise ValueError(f"{n} out of range")
    return n


def _record_time(d):
    """The record's own time: `t` (epoch s), else a numeric `ts`. A forwarder that takes a numeric `ts`
    as the Loki line's time (Cyros does) would file a 5-minute-old period behind a Loki source's cursor,
    so the converter writes `t` and the forwarder stamps the ship time (and adds its own string `ts`)."""
    v = d.get("t")
    if v is None and not isinstance(d.get("ts"), str):
        v = d.get("ts")
    if v is None:
        raise ValueError("no record time (t)")
    return float(v)


def _ip(v):
    return as_v6(str(ipaddress.ip_address(str(v).strip())))


class SnortAppId(Parser):
    """Per-connection app names: JSON lines {"ts", "src", "dst", "sport", "dport", "proto", "app",
    "events"?}, one per connection 5-tuple, app and minute (events = the alerting packets it covers)."""
    table = "appid"

    def feed(self, line):
        if not line.strip():
            return []
        d = json.loads(line)
        app = str(d.get("app") or "").strip()
        if not app or not d.get("src") or not d.get("dst"):
            return []
        return [{"ts": row_ts(_record_time(d)), "src_ip": _ip(d["src"]), "dst_ip": _ip(d["dst"]),
                 "src_port": _u(d.get("sport"), 65535), "dst_port": _u(d.get("dport"), 65535),
                 "proto": _proto(d.get("proto")), "app": app[:100], "events": _u(d.get("events") or 1, 2**32 - 1),
                 "sensor": self.sensor}]


class SnortAppStats(Parser):
    """OpenAppID per-app totals per stats period (several records per app and period: they add up):
    u2openappid's output as-is
    (statTime="1796694300",appName="HTTPS",txBytes="732803",rxBytes="1447511"), or the same as JSON
    {"ts", "app", "tx", "rx"}."""
    table = "appstats"

    def feed(self, line):
        line = line.strip()
        if line.startswith("{"):
            d = json.loads(line)
            ts, app, tx, rx = _record_time(d), d.get("app"), d.get("tx"), d.get("rx")
        else:
            d = dict(_KV.findall(line))
            ts, app, tx, rx = d.get("statTime"), d.get("appName"), d.get("txBytes"), d.get("rxBytes")
        if not ts or not app:
            return []
        return [{"ts": row_ts(float(ts))[:19], "app": str(app)[:100], "tx_bytes": _u(tx, 2**64 - 1),
                 "rx_bytes": _u(rx, 2**64 - 1), "rec": synth_uid(self.sensor, line), "sensor": self.sensor}]


PARSERS = {
    "zeek_dns": ZeekDNS,
    "zeek_ssl": ZeekSSL,
    "zeek_ssh": ZeekSSH,
    "zeek_x509": ZeekX509,
    "zeek_smb": ZeekSMB,
    "zeek_kerberos": ZeekKerberos,
    "zeek_ntlm": ZeekNTLM,
    "zeek_rdp": ZeekRDP,
    "zeek_snmp": ZeekSNMP,
    "net_hostmap": NetHostmap,
    "adguard": AdGuardQueryLog,
    "adguard_api": AdGuardApi,
    "pihole_api": PiholeApi,
    "dnsmasq": Dnsmasq,
    "pihole": Dnsmasq,
    "dnsmasq_leases": DnsmasqLeases,
    "snort_appid": SnortAppId,
    "snort_appstats": SnortAppStats,
}
