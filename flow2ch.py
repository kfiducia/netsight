"""Read goflow2 JSON (one flow per line on stdin) and batch-insert into ClickHouse netsight.flows_in.

Runs as `goflow2 ... | python3 -u flow2ch.py`. Exits on EOF so the container restarts both halves
together. Device/VLAN/ASN enrichment happens inside ClickHouse (flows_mv), not here.

stdlib only (runs on stock python:3.12-slim).
"""
import collections
import json
import os
import queue
import sys
import threading
import time
import urllib.parse
import urllib.request

CH = os.environ.get("CH_URL", "http://clickhouse.netsight.svc.cluster.local:8123")
import chauth  # noqa: E402
CLICKHOUSE = chauth.opener(CH)  # sends CH_USER/CH_PASSWORD; for ClickHouse requests only
BATCH = int(os.environ.get("BATCH_ROWS", "5000"))
FLUSH_S = float(os.environ.get("FLUSH_SECONDS", "5"))
# Hold each flow this long before inserting. ClickHouse names the remote side (remote_name) at insert
# time from recent DNS answers, and a lookup takes ~1-2 min to travel Zeek -> forwarder -> Loki ->
# ingest -> answer dictionary. Inserting immediately would leave most short flows unnamed.
DELAY_S = float(os.environ.get("DELAY_SECONDS", "150"))
STATS_S = 300


def log(*a):
    print(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), *a, file=sys.stderr, flush=True)


def as_v6(ip):
    if not ip:
        return "::"
    return ip if ":" in ip else "::ffff:" + ip


def ts_str(ns):
    s = ns / 1e9
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(s)) + f".{int((s % 1) * 1000):03d}"


def to_row(f):
    recv = int(f.get("time_received_ns") or time.time_ns())
    start = int(f.get("time_flow_start_ns") or 0) or recv
    end = int(f.get("time_flow_end_ns") or 0) or start
    return {
        "ts": ts_str(start),
        "ts_end": ts_str(end),
        "src_ip": as_v6(f.get("src_addr", "")),
        "dst_ip": as_v6(f.get("dst_addr", "")),
        "src_port": int(f.get("src_port") or 0),
        "dst_port": int(f.get("dst_port") or 0),
        "proto": str(f.get("proto", "")),
        "bytes": int(f.get("bytes") or 0),
        "packets": int(f.get("packets") or 0),
        "in_if": int(f.get("in_if") or 0),
        "out_if": int(f.get("out_if") or 0),
        "sampler": as_v6(f.get("sampler_address", "")),
    }


def parse_json_records(line):
    """Yield every JSON object on the line. goflow2's file transport can write two
    IPFIX records on one line from unsynchronized writes; json.loads chokes on the
    'Extra data' and drops both. raw_decode() peels objects off one at a time."""
    decoder = json.JSONDecoder()
    idx, n = 0, len(line)
    while idx < n:
        while idx < n and line[idx].isspace():
            idx += 1
        if idx >= n:
            return
        obj, idx = decoder.raw_decode(line, idx)
        yield obj


def insert(rows):
    q = urllib.parse.urlencode({
        "query": "INSERT INTO netsight.flows_in FORMAT JSONEachRow",
        "input_format_skip_unknown_fields": 1,
        "date_time_input_format": "best_effort",
    })
    body = "\n".join(json.dumps(r, separators=(",", ":")) for r in rows).encode()
    for attempt in range(10):
        try:
            req = urllib.request.Request(f"{CH}/?{q}", data=body, method="POST")
            CLICKHOUSE.open(req, timeout=120).read()
            return True
        except Exception as e:
            log(f"insert failed (attempt {attempt + 1}, {len(rows)} rows): {e}")
            time.sleep(min(60, 2 ** attempt))
    log(f"DROPPED {len(rows)} rows after retries")
    return False


def reader(q):
    for line in sys.stdin:
        line = line.strip()
        if line:
            q.put(line)
    q.put(None)


def main():
    log(f"flow2ch start: ch={CH} batch={BATCH} flush={FLUSH_S}s")
    q = queue.Queue(maxsize=200000)
    threading.Thread(target=reader, args=(q,), daemon=True).start()
    held = collections.deque()  # (arrival_time, row), oldest first
    last_flush, last_stats = time.time(), time.time()
    total = bad = 0
    eof = False
    while not eof:
        try:
            item = q.get(timeout=1)
        except queue.Empty:
            item = ""
        if item is None:
            eof = True
        elif item:
            try:
                for obj in parse_json_records(item):
                    held.append((time.time(), to_row(obj)))
            except Exception as e:
                bad += 1
                if bad <= 5:
                    log(f"skip bad record: {e}: {item[:200]}")
        now = time.time()
        if held and (now - last_flush >= FLUSH_S or eof):
            cutoff = now if eof else now - DELAY_S
            while held and held[0][0] <= cutoff:
                buf = []
                while held and held[0][0] <= cutoff and len(buf) < BATCH:
                    buf.append(held.popleft()[1])
                if insert(buf):
                    total += len(buf)
            last_flush = now
        if now - last_stats >= STATS_S:
            log(f"stats: inserted={total} bad={bad} queue={q.qsize()} held={len(held)}")
            last_stats = now
    log("stdin closed (goflow2 exited); exiting so the pod restarts")
    sys.exit(1)


if __name__ == "__main__":
    main()
