"""Daily ASN/country refresh: iptoasn.com ip2asn-combined -> netsight.asn_prefix (via stage + EXCHANGE).

iptoasn publishes start/end ranges; ClickHouse's ip_trie dictionary wants CIDRs, so each range is
summarized into its covering CIDR set. Unrouted ranges (AS0) are skipped.

stdlib only (runs on stock python:3.12-slim).
"""
import gzip
import io
import ipaddress
import json
import os
import sys
import time
import urllib.parse
import urllib.request

CH = os.environ.get("CH_URL", "http://clickhouse.netsight.svc.cluster.local:8123")
import chauth  # noqa: E402
import download  # noqa: E402
CLICKHOUSE = chauth.opener(CH)  # sends CH_USER/CH_PASSWORD; for ClickHouse requests only
SRC = os.environ.get("ASN_URL", "https://iptoasn.com/data/ip2asn-combined.tsv.gz")
MIN_PREFIXES = int(os.environ.get("MIN_PREFIXES", "200000"))  # sanity floor before swapping in
# The table is about 11 MB, 55 MB unpacked (2026-12).
MAX_BYTES = int(os.environ.get("ASN_MAX_BYTES", str(64 << 20)))
MAX_UNPACKED = int(os.environ.get("ASN_MAX_UNPACKED_BYTES", str(256 << 20)))


def log(*a):
    print(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), *a, file=sys.stderr, flush=True)


def ch(sql, data=None):
    url = f"{CH}/?" + urllib.parse.urlencode({"query": sql})
    req = urllib.request.Request(url, data=data, method="POST")
    with CLICKHOUSE.open(req, timeout=600) as r:
        return r.read().decode()


def main():
    log(f"downloading {SRC}")
    # iptoasn's CDN 403s the default Python-urllib User-Agent.
    req = urllib.request.Request(SRC, headers={"User-Agent": "netsight-asn/1.0 (+homelab daily refresh)"})
    raw = download.read(req, MAX_BYTES, timeout=60, total=600)
    rows, unpacked = [], 0
    with gzip.open(io.BytesIO(raw), "rt", encoding="utf-8", errors="replace") as f:
        while line := f.readline(65536):   # no line is that long, and one without an end stays small
            unpacked += len(line)
            if unpacked > MAX_UNPACKED:
                raise SystemExit(f"more than {MAX_UNPACKED} bytes unpacked; refusing to load")
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 5 or parts[2] == "0":
                continue
            start, end, asn, cc, name = parts[:5]
            try:
                nets = ipaddress.summarize_address_range(ipaddress.ip_address(start), ipaddress.ip_address(end))
            except ValueError:
                continue
            for n in nets:
                rows.append({"prefix": str(n), "asn": int(asn), "country": cc, "as_name": name[:120]})
    log(f"{len(rows)} prefixes")
    if len(rows) < MIN_PREFIXES:
        raise SystemExit(f"only {len(rows)} prefixes (< {MIN_PREFIXES}); refusing to swap in")
    ch("TRUNCATE TABLE netsight.asn_prefix_stage")
    for i in range(0, len(rows), 100000):
        chunk = "\n".join(json.dumps(r, separators=(",", ":")) for r in rows[i:i + 100000]).encode()
        ch("INSERT INTO netsight.asn_prefix_stage FORMAT JSONEachRow", data=chunk)
    ch("EXCHANGE TABLES netsight.asn_prefix AND netsight.asn_prefix_stage")
    ch("SYSTEM RELOAD DICTIONARY netsight.asn_dict")
    log("asn_prefix swapped in and dictionary reloaded")


if __name__ == "__main__":
    main()
