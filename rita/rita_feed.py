"""Export Netsight data as Zeek JSON logs for RITA (https://github.com/activecm/rita).

RITA only reads Zeek logs. We have no full Zeek on every VLAN, but pfSense pflow gives us every
connection on every VLAN with the fields RITA's conn.log parser needs, and the per-VLAN DNS-only
Zeek gives dns.log. This job writes, per hour:

  <day>/conn.HH_00_00-..log.gz one record per pf state: pflow exports each state once per
                               direction, so the two records (same 5-tuple, same start time) are
                               merged into orig/resp bytes + packets. Keyed by connection END time,
                               the way Zeek logs a connection when it closes.
  <day>/dns.HH_00_00-..log.gz  from the netsight_dns sensors (all VLANs, client MAC-attributed).

Gaps vs real Zeek, documented so findings are read correctly: no conn_state/history (pflow has no
TCP flags; we write "SF"), bytes are IP-level, and there are no http/ssl logs (RITA's
missing-host-header and MIME modifiers never fire; FQDN beacons rely on DNS only).

stdlib only. Usage: python3 rita_feed.py --out /logs/current [--hours N]
"""
import argparse
import gzip
import ipaddress
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

CH = os.environ.get("CH_URL", "http://clickhouse.netsight.svc.cluster.local:8123")
CH_USER = os.environ.get("CH_USER", "investigator")
# Sent as headers (never in the URL). Empty = no password (a local test).
CH_AUTH = {"X-ClickHouse-User": CH_USER, **({"X-ClickHouse-Key": os.environ["CH_PASSWORD"]}
                                             if os.environ.get("CH_PASSWORD") else {})}
RCODES = {"NOERROR": 0, "FORMERR": 1, "SERVFAIL": 2, "NXDOMAIN": 3, "NOTIMP": 4, "REFUSED": 5}


def log(*a):
    print(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), *a, file=sys.stderr, flush=True)


def urlopen_ch(req, timeout):
    """urlopen that rides out a new pod's first moments: k3s admits a fresh pod through the
    clickhouse-ingress NetworkPolicy only shortly after it starts, and until then its connections are
    REJECTed ("Connection refused"). That killed the first pod of most runs. Verified 2026-11-20 with
    a probe pod: its first connect is refused, the next one 0.5s later succeeds."""
    for attempt in range(10):
        try:
            return urllib.request.urlopen(req, timeout=timeout)
        except urllib.error.URLError as e:
            if not isinstance(e.reason, ConnectionRefusedError) or attempt == 9:
                raise
            time.sleep(1)


def ch_rows(sql, params):
    q = {"max_execution_time": "300", "output_format_json_quote_64bit_integers": "0"}
    q.update({f"param_{k}": str(v) for k, v in params.items()})
    req = urllib.request.Request(CH + "/?" + urllib.parse.urlencode(q), data=(sql + " FORMAT JSONEachRow").encode(),
                                 method="POST", headers=CH_AUTH)
    with urlopen_ch(req, timeout=600) as r:
        for line in r:
            if line.strip():
                yield json.loads(line)


CONN_SQL = """
SELECT
    toUnixTimestamp64Milli(ts) / 1000 AS ts_s,
    local_ip, local_port, rip, rport, lower(proto) AS proto,
    toUnixTimestamp64Milli(max(ts_end)) / 1000 - toUnixTimestamp64Milli(ts) / 1000 AS duration,
    sumIf(up, direction = 'out') AS up_b, sumIf(down, direction = 'in') AS down_b,
    sumIf(packets, direction = 'out') AS up_p, sumIf(packets, direction = 'in') AS down_p,
    cityHash64(local_ip, local_port, rip, rport, proto, ts) AS h
FROM netsight.conn
WHERE direction IN ('in', 'out')
  AND ts_end >= toDateTime64({s:UInt32}, 3) AND ts_end < toDateTime64({e:UInt32}, 3)
GROUP BY ts, local_ip, local_port, rip, rport, proto
"""

DNS_SQL = """
SELECT toUnixTimestamp64Milli(ts) / 1000 AS ts_s, uid, trans_id,
       replaceOne(toString(client_ip), '::ffff:', '') AS client, replaceOne(toString(server_ip), '::ffff:', '') AS server,
       proto, query, qtype, rcode, answers, rejected, rtt
FROM netsight.dns_raw
WHERE sensor = 'netsight_dns' AND ts >= toDateTime64({s:UInt32}, 3) AND ts < toDateTime64({e:UInt32}, 3)
"""


def conn_record(r):
    proto = "icmp" if r["proto"] in ("icmp", "ipv6-icmp", "icmpv6") else r["proto"]
    if proto == "icmp":
        # pflow carries the ICMP id/sequence in the port fields; Zeek (and RITA) expect type/code.
        # Type/code aren't exported, so use echo-request (8/0): keeps pings from looking like
        # thousands of distinct "ports".
        r = dict(r, local_port=8, rport=0)
    # Who opened it? pflow doesn't say. A local service port (<1024) talking to a remote ephemeral
    # port means the remote side connected in (port-forwards); everything else is outbound.
    local_orig = not (r["local_port"] < 1024 <= r["rport"])
    if local_orig:
        o_h, o_p, r_h, r_p = r["local_ip"], r["local_port"], r["rip"], r["rport"]
        ob, rb, op, rp = r["up_b"], r["down_b"], r["up_p"], r["down_p"]
    else:
        o_h, o_p, r_h, r_p = r["rip"], r["rport"], r["local_ip"], r["local_port"]
        ob, rb, op, rp = r["down_b"], r["up_b"], r["down_p"], r["up_p"]
    return {
        "ts": r["ts_s"], "uid": "C%016x" % (r["h"] & 0xFFFFFFFFFFFFFFFF),
        "id.orig_h": o_h, "id.orig_p": o_p, "id.resp_h": r_h, "id.resp_p": r_p,
        "proto": proto, "service": "", "duration": max(0.0, r["duration"]),
        "orig_bytes": ob, "resp_bytes": rb, "conn_state": "SF",
        "local_orig": local_orig, "local_resp": not local_orig, "missed_bytes": 0, "history": "",
        "orig_pkts": op, "orig_ip_bytes": ob, "resp_pkts": rp, "resp_ip_bytes": rb,
    }


def dns_record(r):
    return {
        "ts": r["ts_s"], "uid": r["uid"] or "D%x" % abs(hash((r["ts_s"], r["query"]))),
        "id.orig_h": r["client"], "id.orig_p": 0, "id.resp_h": r["server"], "id.resp_p": 53,
        "proto": r["proto"] or "udp", "trans_id": r["trans_id"], "rtt": r["rtt"], "query": r["query"],
        "qclass": 1, "qclass_name": "C_INTERNET", "qtype": 0, "qtype_name": r["qtype"],
        "rcode": RCODES.get(r["rcode"], 0), "rcode_name": r["rcode"] or "NOERROR",
        "AA": False, "TC": False, "RD": True, "RA": bool(r["answers"]), "Z": 0,
        "answers": r["answers"], "TTLs": [0.0] * len(r["answers"]), "rejected": bool(r["rejected"]),
    }


def export_hour(start, out):
    # Zeek archive layout, which RITA parses: <YYYY-MM-DD>/<type>.HH_00_00-HH_00_00.log.gz (UTC).
    day = time.strftime("%Y-%m-%d", time.gmtime(start))
    hh = time.gmtime(start).tm_hour
    stamp = f"{day} {hh:02d}h"
    os.makedirs(os.path.join(out, day), exist_ok=True)
    counts = {}
    for name, sql, fn in (("conn", CONN_SQL, conn_record), ("dns", DNS_SQL, dns_record)):
        path = os.path.join(out, day, f"{name}.{hh:02d}_00_00-{(hh + 1) % 24:02d}_00_00.log.gz")
        n = 0
        with gzip.open(path + ".tmp", "wt") as fh:
            for row in ch_rows(sql, {"s": start, "e": start + 3600}):
                fh.write(json.dumps(fn(row), separators=(",", ":")) + "\n")
                n += 1
        os.replace(path + ".tmp", path)
        counts[name] = n
    log(f"hour {stamp}: conn={counts['conn']} dns={counts['dns']}")
    return counts


V6_PLACEHOLDER = '"__NETSIGHT_V6_56__"'


def learned_v6_56s():
    """The ISP-delegated /56(s) vlan_dict has learned from the LAN, e.g. ['2001:db8:2953:bf00::/56']:
    the /56 supernet of every learned VLAN /64. Parsed with ipaddress because the dictionary prints keys
    zero-compressed (a /56 like ...:0a00 shows up as ...:a11::/64), and IPv4 rows as ::ffff:x/120."""
    out = set()
    for row in ch_rows("SELECT DISTINCT prefix FROM netsight.vlan_dict", {}):
        try:
            n = ipaddress.ip_network(row["prefix"], strict=False)
        except ValueError:
            continue
        if n.version == 6 and n.prefixlen == 64 and n.network_address.ipv4_mapped is None:
            out.add(str(n.supernet(new_prefix=56)))
    return sorted(out)


def render_config(template, dest):
    """Write RITA's config.hjson with the placeholder line replaced by the learned /56(s). With none
    learned (e.g. hostmap empty), fall back to the unused documentation range so the file stays valid
    and RITA still runs (failing would lose the hour's import); IPv6 GUAs then count as external."""
    with open(template) as fh:
        text = fh.read()
    if V6_PLACEHOLDER not in text:
        raise SystemExit(f"{template}: placeholder {V6_PLACEHOLDER} not found")
    nets = learned_v6_56s()
    if not nets:
        log("WARNING config: no IPv6 /56 learned from vlan_dict; RITA will treat home IPv6 as external")
    indent = text[:text.index(V6_PLACEHOLDER)].rsplit("\n", 1)[1]
    body = (",\n" + indent).join(json.dumps(n) for n in nets) if nets else '"2001:db8::/32"'
    with open(dest + ".tmp", "w") as fh:
        fh.write(text.replace(V6_PLACEHOLDER, body))
    os.replace(dest + ".tmp", dest)
    log(f"config: internal IPv6 /56 = {nets or 'none'} -> {dest}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--hours", type=int, default=1, help="how many complete hours back to export")
    ap.add_argument("--intel-out", help="also write cytr-listed IPs/domains seen by Netsight as a RITA feed (.txt)")
    ap.add_argument("--config-template", help="RITA config.hjson containing the __NETSIGHT_V6_56__ placeholder")
    ap.add_argument("--config-out", help="where to write the rendered config.hjson")
    a = ap.parse_args()
    if bool(a.config_template) != bool(a.config_out):
        ap.error("--config-template and --config-out go together")
    if a.config_template:
        render_config(a.config_template, a.config_out)
    os.makedirs(a.out, exist_ok=True)
    if a.intel_out:
        # RITA custom feed: one IP or FQDN per line. Only indicators Netsight has actually seen and
        # cytr.io lists (intel_dict), so RITA's threat-intel score reflects your own feeds.
        n = 0
        with open(a.intel_out, "w") as fh:
            fh.write("# Netsight x cytr.io: listed indicators seen on the home network\n")
            for row in ch_rows("SELECT indicator FROM netsight.intel_dict", {}):
                fh.write(row["indicator"] + "\n")
                n += 1
        log(f"intel feed: {n} indicators -> {a.intel_out}")
    # Last complete hour; flows land ~2-5 min after a connection ends, so run at :15 or later.
    last = (int(time.time()) // 3600) * 3600 - 3600
    for h in range(a.hours - 1, -1, -1):
        export_hour(last - h * 3600, a.out)


if __name__ == "__main__":
    main()
