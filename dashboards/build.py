#!/usr/bin/env python3
"""Generate the Netsight Grafana dashboards as sidecar-loaded ConfigMaps.

    python3 dashboards/build.py OVERLAY/site.toml OUT_DIR   # writes OUT_DIR/dashboard-netsight-*.yaml

Edit the panels here, not the generated YAML. The output is ConfigMaps for Grafana's dashboard sidecar
(label grafana_dashboard=1, namespace monitoring). Datasource: a ClickHouse datasource with uid
`netsight-ch`, pointed at clickhouse.netsight:8123 as user `grafana`.
"""
import json
import os
import re
import sys
import tomllib

if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    SITE_TOML, OUT_DIR = sys.argv[1], sys.argv[2]
else:  # imported by the tests: build against the example site
    SITE_TOML, OUT_DIR = os.path.join(os.path.dirname(__file__), "..", "example", "site.toml"), None
# Site values (URLs, router name) come from the overlay's site.toml; site-specific SQL is behind the
# netsight_* functions that site.sql defines in ClickHouse.
with open(SITE_TOML, "rb") as _fh:
    _RAW = tomllib.load(_fh)
SITE = _RAW.get("site", {})
# Flow-map colours per VLAN name: site.toml [dashboards] vlan_colors, else a fixed cycle over the networks.
_AUTO = ["#4c8dff", "#e0b33a", "#3fbf7f", "#e5604f", "#9d6bdf", "#3cb8c6", "#8aa4c8", "#c99a2e"]
_COLORS = _RAW.get("dashboards", {}).get("vlan_colors") or {
    n["name"]: _AUTO[i % len(_AUTO)] for i, n in enumerate(_RAW.get("networks", []))}
for _k, _v in _COLORS.items():
    if not re.match(r"^#[0-9a-fA-F]{6}$", str(_v)) or not re.match(r"^[A-Za-z0-9 ._-]+$", _k):
        raise SystemExit(f"site.toml dashboards.vlan_colors: {_k!r} = {_v!r} (want a network name = \"#rrggbb\")")
PALETTE_JS = "{ " + ", ".join(f"{k if re.match(r'^[A-Za-z_][A-Za-z0-9_]*$', k) else json.dumps(k)}: '{v}'"
                               for k, v in _COLORS.items()) + " }"
ROUTER = SITE.get("router_name", "router")
INV_BASE = SITE.get("investigator_url", "").rstrip("/")
if not INV_BASE:
    raise SystemExit("site.toml: [site] investigator_url is required for the dashboards' Investigator links")
DS = {"type": "grafana-clickhouse-datasource", "uid": "netsight-ch"}
TS, TABLE = 0, 1  # sqlds format codes
DEV = "'${device}'"
DEVICE_LINK = "/d/netsight-device/netsight-device?var-device=${__value.raw}&${__url_time_range}"
# Investigator (custom UI): ports, protocols and single connections. Times are Unix seconds; filters are
# f=<key>:<op>:<value>, repeatable.
INV = INV_BASE + "/?from=${__from:date:seconds}&to=${__to:date:seconds}"
INV_DEVICE_LINK = INV + "&f=device:=:${__value.raw}&levels=device,domain,port"
BYTES_COLS = "/^(down|up|bytes|sent|received|download|upload)$/"
DOMAIN = "if(cutToFirstSignificantSubdomain(query) = '', query, cutToFirstSignificantSubdomain(query))"
PLAIN_IP = "replaceOne(toString({}), '::ffff:', '')"


def q(sql, fmt=TABLE):
    return [{
        "refId": "A", "datasource": DS, "editorType": "sql", "format": fmt,
        "queryType": "timeseries" if fmt == TS else "table",
        "rawSql": " ".join(sql.split()), "pluginVersion": "4.23.0",
    }]


def grid(x, y, w, h):
    return {"x": x, "y": y, "w": w, "h": h}


def stat(title, sql, pos, unit="short", desc=""):
    return {
        "type": "stat", "title": title, "description": desc, "datasource": DS, "gridPos": pos,
        "targets": q(sql),
        "fieldConfig": {"defaults": {"unit": unit, "color": {"mode": "fixed", "fixedColor": "text"}}, "overrides": []},
        "options": {"reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
                    "colorMode": "none", "graphMode": "none", "textMode": "value"},
    }


def series(title, sql, pos, unit="decbytes", negative=None, stack=False, desc=""):
    overrides = []
    if negative:
        overrides.append({"matcher": {"id": "byName", "options": negative},
                          "properties": [{"id": "custom.transform", "value": "negative-Y"}]})
    return {
        "type": "timeseries", "title": title, "description": desc, "datasource": DS, "gridPos": pos,
        "targets": q(sql, TS),
        "fieldConfig": {
            "defaults": {"unit": unit, "custom": {
                "drawStyle": "line", "lineWidth": 1, "fillOpacity": 18, "gradientMode": "opacity",
                "showPoints": "never", "stacking": {"mode": "normal" if stack else "none"}}},
            "overrides": overrides,
        },
        "options": {"legend": {"displayMode": "list", "placement": "bottom"}, "tooltip": {"mode": "multi"}},
    }


def table(title, sql, pos, link_col=None, desc="", sort=None):
    overrides = [{"matcher": {"id": "byRegexp", "options": BYTES_COLS},
                  "properties": [{"id": "unit", "value": "decbytes"}]}]
    if link_col:
        overrides.append({"matcher": {"id": "byName", "options": link_col},
                          "properties": [{"id": "links", "value": [
                              {"title": "Open device", "url": DEVICE_LINK},
                              {"title": "Ports & connections (Investigator)", "url": INV_DEVICE_LINK, "targetBlank": True}]}]})
    p = {
        "type": "table", "title": title, "description": desc, "datasource": DS, "gridPos": pos,
        "targets": q(sql),
        "fieldConfig": {"defaults": {"custom": {"align": "auto", "cellOptions": {"type": "auto"}}}, "overrides": overrides},
        "options": {"showHeader": True, "cellHeight": "sm", "footer": {"show": False}},
    }
    if sort:
        p["options"]["sortBy"] = [{"displayName": sort, "desc": True}]
    return p


def text(content, pos):
    return {"type": "text", "title": "", "gridPos": pos, "options": {"mode": "markdown", "content": content}}


def dashboard(uid, title, panels, templating, time_from="now-24h", desc="", links=()):
    for i, p in enumerate(panels, 1):
        p["id"] = i
    return {
        "uid": uid, "title": title, "description": desc, "tags": ["netsight", "network", "clickhouse"],
        "timezone": "browser", "schemaVersion": 39, "version": 1, "editable": True, "refresh": "5m",
        "time": {"from": time_from, "to": "now"}, "templating": {"list": templating},
        "links": [{"title": "Netsight", "type": "dashboards", "tags": ["netsight"], "asDropdown": False}, *links],
        "panels": panels,
    }


# ── Device ──────────────────────────────────────────────────────────────────────────────────
DEVICE_VAR = {
    "type": "query", "name": "device", "label": "Device", "datasource": DS, "refresh": 2, "sort": 0,
    "description": "Devices seen in the last 30 days. Value is the MAC (or ip:<addr> for a device with no DNS-learned MAC).",
    "query": " ".join("""
        SELECT mac, concat(netsight_short_host(dictGetOrDefault('netsight.mac_name', 'host', tuple(mac), if(host = '', mac, host))), '  ·  ', vlan, '  ·  ', mac) FROM (
          SELECT mac, argMax(host, seen) AS host, argMax(vlan, seen) AS vlan FROM (
            SELECT mac, host, vlan, last_seen AS seen FROM netsight.ip_seen
            UNION ALL
            SELECT mac, host, vlan, toDateTime(day) AS seen FROM netsight.device_1d WHERE day >= today() - 30
          ) WHERE mac != '' GROUP BY mac
        ) ORDER BY 2""".split()),
}

device_panels = [
    table("Identity", f"""
        SELECT {DEV} AS mac,
               dictGetOrDefault('netsight.mac_name', 'host', tuple({DEV}), '') AS name,
               argMax(vlan, last_seen) AS vlan,
               if(substring({DEV}, 2, 1) IN ('2', '6', 'a', 'e'), 'randomized (private Wi-Fi address)', 'hardware') AS mac_type,
               arrayStringConcat(groupUniqArray(8)({PLAIN_IP.format('ip')}), ', ') AS recent_addresses,
               max(last_seen) AS last_active
        FROM netsight.ip_seen WHERE mac = {DEV}""", grid(0, 0, 24, 3)),
    stat("Downloaded", f"SELECT sum(bytes) FROM netsight.flows_raw WHERE dst_mac = {DEV} AND $__timeFilter(ts)",
         grid(0, 3, 6, 4), "decbytes"),
    stat("Uploaded", f"SELECT sum(bytes) FROM netsight.flows_raw WHERE src_mac = {DEV} AND $__timeFilter(ts)",
         grid(6, 3, 6, 4), "decbytes"),
    stat("DNS lookups", f"SELECT count() FROM netsight.dns_raw WHERE client_mac = {DEV} AND $__timeFilter(ts)",
         grid(12, 3, 6, 4)),
    stat("Blocked lookups", f"SELECT countIf(netsight_dns_blocked(answers)) FROM netsight.dns_raw WHERE client_mac = {DEV} AND $__timeFilter(ts)",
         grid(18, 3, 6, 4), desc="Lookups the DNS blocker answered with a sinkhole address (site.toml dns.sinkhole_answers)."),
    series("Traffic", f"""
        SELECT $__timeInterval(ts) AS time, sumIf(bytes, dst_mac = {DEV}) AS download, sumIf(bytes, src_mac = {DEV}) AS upload
        FROM netsight.flows_raw WHERE (src_mac = {DEV} OR dst_mac = {DEV}) AND $__timeFilter(ts)
        GROUP BY time ORDER BY time""", grid(0, 7, 24, 8), negative="upload",
           desc="Download above the line, upload below. Bytes per interval."),
    table("Top domains", f"""
        SELECT {DOMAIN} AS domain, count() AS lookups, countIf(netsight_dns_blocked(answers)) AS blocked, max(ts) AS last_seen
        FROM netsight.dns_raw WHERE client_mac = {DEV} AND $__timeFilter(ts)
        GROUP BY domain ORDER BY lookups DESC LIMIT 100""", grid(0, 15, 8, 11)),
    table("Where the bytes went (network)", f"""
        SELECT remote_asn AS asn, any(remote_as_name) AS network, any(remote_country) AS cc,
               sumIf(bytes, dst_mac = {DEV}) AS down, sumIf(bytes, src_mac = {DEV}) AS up
        FROM netsight.flows_raw WHERE (src_mac = {DEV} OR dst_mac = {DEV}) AND direction IN ('in', 'out') AND $__timeFilter(ts)
        GROUP BY asn ORDER BY down + up DESC LIMIT 100""", grid(8, 15, 10, 11)),
    table("Countries", f"""
        SELECT remote_country AS cc, sumIf(bytes, dst_mac = {DEV}) AS down, sumIf(bytes, src_mac = {DEV}) AS up, count() AS flows
        FROM netsight.flows_raw WHERE (src_mac = {DEV} OR dst_mac = {DEV}) AND direction IN ('in', 'out') AND $__timeFilter(ts)
        GROUP BY cc ORDER BY down + up DESC""", grid(18, 15, 6, 11)),
    table("New domains (first seen in the last 7 days)", f"""
        SELECT domain, min(day) AS first_seen, sum(queries) AS lookups, sum(blocked) AS blocked_lookups
        FROM netsight.dns_1d WHERE mac = {DEV}
        GROUP BY domain HAVING first_seen >= today() - 7 ORDER BY first_seen DESC, lookups DESC LIMIT 200""",
          grid(0, 26, 8, 10), desc="Compared against everything this device has looked up since Netsight started "
                                    "(up to 13 months). Everything is 'new' during the first week of collection."),
    table("Other internal devices it talked to", f"""
        SELECT if(src_mac = {DEV}, dst_mac, src_mac) AS peer,
               any(if(src_mac = {DEV}, dst_host, src_host)) AS name,
               any(if(src_mac = {DEV}, dst_vlan, src_vlan)) AS vlan,
               sumIf(bytes, src_mac = {DEV}) AS sent, sumIf(bytes, dst_mac = {DEV}) AS received, count() AS flows
        FROM netsight.flows_raw WHERE direction = 'internal' AND (src_mac = {DEV} OR dst_mac = {DEV}) AND $__timeFilter(ts)
        GROUP BY peer ORDER BY sent + received DESC LIMIT 100""", grid(16, 26, 8, 10), link_col="peer"),
    {**table("Internet ports", f"""
        SELECT proto, if(direction = 'in', src_port, dst_port) AS port, sumIf(bytes, direction = 'in') AS down,
               sumIf(bytes, direction = 'out') AS up, uniqExact(remote_ip) AS remotes, any(remote_as_name) AS example_network
        FROM netsight.flows_raw WHERE (src_mac = {DEV} OR dst_mac = {DEV}) AND direction IN ('in', 'out') AND $__timeFilter(ts)
        GROUP BY proto, port ORDER BY down + up DESC LIMIT 100""", grid(8, 26, 8, 10),
          desc="The remote side's port (443 = HTTPS, 53 = DNS, 123 = NTP...). Click a port for those connections, with "
               "the hostname and service name, in the Investigator. A device that serves the internet shows the "
               "clients' random ports here instead."),
     "fieldConfig": {"defaults": {"custom": {"align": "auto", "cellOptions": {"type": "auto"}}}, "overrides": [
         {"matcher": {"id": "byRegexp", "options": BYTES_COLS}, "properties": [{"id": "unit", "value": "decbytes"}]},
         {"matcher": {"id": "byName", "options": "port"}, "properties": [{"id": "links", "value": [
             {"title": "These connections (Investigator)", "targetBlank": True,
              "url": INV + "&tab=connections&f=device:=:${device}&f=port:=:${__value.raw}"}]}]}]}},
    series("DNS lookups", f"""
        SELECT $__timeInterval(ts) AS time, count() AS lookups, countIf(netsight_dns_blocked(answers)) AS blocked
        FROM netsight.dns_raw WHERE client_mac = {DEV} AND $__timeFilter(ts) GROUP BY time ORDER BY time""",
           grid(0, 36, 24, 6), unit="short"),
    table("Recent connections (with the domain it looked up)", f"""
        SELECT f.ts AS time, f.direction AS direction, {PLAIN_IP.format('f.peer_ip')} AS peer, d.query AS domain,
               f.proto AS proto, f.port AS port, f.down AS down, f.up AS up, f.network AS network
        FROM (
          SELECT ts, direction, if(src_mac = {DEV}, dst_ip, src_ip) AS peer_ip, proto,
                 if(src_mac = {DEV}, dst_port, src_port) AS port,
                 if(dst_mac = {DEV}, bytes, 0) AS down, if(src_mac = {DEV}, bytes, 0) AS up, remote_as_name AS network
          FROM netsight.flows_raw WHERE (src_mac = {DEV} OR dst_mac = {DEV}) AND $__timeFilter(ts)
          ORDER BY ts DESC LIMIT 1000
        ) AS f
        ASOF LEFT JOIN (
          SELECT toIPv6(a) AS ip, ts AS dts, query FROM netsight.dns_raw ARRAY JOIN answers AS a
          WHERE client_mac = {DEV} AND ts >= $__fromTime - INTERVAL 1 DAY AND ts <= $__toTime
            AND (isIPv4String(a) OR isIPv6String(a))
        ) AS d ON f.peer_ip = d.ip AND f.ts >= d.dts
        ORDER BY time DESC""", grid(0, 42, 24, 14),
          desc="The domain is the most recent DNS answer this device received for that IP before the connection "
               "started (ASOF JOIN). Blank = no matching lookup (hard-coded IP, DoH, or a cached answer older than a day)."),
]

# ── Overview ────────────────────────────────────────────────────────────────────────────────
VLAN_VAR = {
    "type": "query", "name": "vlan", "label": "VLAN", "datasource": DS, "refresh": 1, "multi": True,
    "includeAll": True, "current": {"text": "All", "value": "$__all"},
    # site.toml's networks, plus any private network it doesn't list (schema.sql netsight_unlisted) seen lately.
    "query": "SELECT name FROM (SELECT vlan_name AS name FROM netsight.vlan_subnets WHERE NOT endsWith(prefix, '/32') "
             "UNION DISTINCT SELECT vlan AS name FROM netsight.flows_1h WHERE hour > now() - INTERVAL 7 DAY "
             "AND startsWith(vlan, 'unlisted ')) ORDER BY 1",
}
V = "(${vlan:singlequote})"
DOH_IPS = "('1.1.1.1','1.0.0.1','8.8.8.8','8.8.4.4','9.9.9.9','149.112.112.112','94.140.14.14','208.67.222.222')"

overview_panels = [
    stat("Downloaded", f"SELECT sum(bytes) FROM netsight.flows_raw WHERE direction = 'in' AND dst_vlan IN {V} AND $__timeFilter(ts)",
         grid(0, 0, 5, 4), "decbytes"),
    stat("Uploaded", f"SELECT sum(bytes) FROM netsight.flows_raw WHERE direction = 'out' AND src_vlan IN {V} AND $__timeFilter(ts)",
         grid(5, 0, 5, 4), "decbytes"),
    stat("Active devices", f"SELECT uniqExact(client_mac) FROM netsight.dns_raw WHERE client_mac != '' AND vlan IN {V} AND $__timeFilter(ts)",
         grid(10, 0, 4, 4), desc="Distinct MACs that made a DNS lookup."),
    stat("DNS lookups", f"SELECT count() FROM netsight.dns_raw WHERE vlan IN {V} AND $__timeFilter(ts)", grid(14, 0, 5, 4)),
    stat("Blocked", f"SELECT countIf(netsight_dns_blocked(answers)) / count() FROM netsight.dns_raw WHERE vlan IN {V} AND $__timeFilter(ts)",
         grid(19, 0, 5, 4), "percentunit", desc="Share of lookups the DNS blocker answered with a sinkhole address."),
    series("Download by VLAN", f"""
        SELECT $__timeInterval(ts) AS time, dst_vlan AS vlan, sum(bytes) AS bytes FROM netsight.flows_raw
        WHERE direction = 'in' AND dst_vlan IN {V} AND $__timeFilter(ts) GROUP BY time, vlan ORDER BY time""",
           grid(0, 4, 12, 8), stack=True),
    series("Upload by VLAN", f"""
        SELECT $__timeInterval(ts) AS time, src_vlan AS vlan, sum(bytes) AS bytes FROM netsight.flows_raw
        WHERE direction = 'out' AND src_vlan IN {V} AND $__timeFilter(ts) GROUP BY time, vlan ORDER BY time""",
           grid(12, 4, 12, 8), stack=True),
    table("Top devices", f"""
        SELECT mac, dictGetOrDefault('netsight.mac_name', 'host', tuple(mac), any(host)) AS name, any(vlan) AS vlan_name, sum(bytes_down) AS down, sum(bytes_up) AS up, sum(flows) AS flow_count
        FROM netsight.flows_1h WHERE hour >= toStartOfHour($__fromTime) AND hour <= $__toTime AND vlan IN {V} AND mac != ''
        GROUP BY mac ORDER BY down + up DESC LIMIT 50""", grid(0, 12, 12, 12), link_col="mac",
          desc="Hourly rollup, so the edges of the time range round to the hour. Click a MAC to open its device page."),
    table("Top domains", f"""
        SELECT {DOMAIN} AS domain, count() AS lookups, uniqExact(client_mac) AS devices, countIf(netsight_dns_blocked(answers)) AS blocked
        FROM netsight.dns_raw WHERE vlan IN {V} AND $__timeFilter(ts) GROUP BY domain ORDER BY lookups DESC LIMIT 100""",
          grid(12, 12, 12, 12)),
    table("Traffic between VLANs", f"""
        SELECT src_vlan AS from_vlan, dst_vlan AS to_vlan, sum(bytes) AS bytes, count() AS flows,
               uniqExact(src_mac) AS senders
        FROM netsight.flows_raw WHERE direction = 'internal' AND src_vlan != dst_vlan
          AND (src_vlan IN {V} OR dst_vlan IN {V}) AND $__timeFilter(ts)
        GROUP BY from_vlan, to_vlan ORDER BY bytes DESC""", grid(0, 24, 8, 9),
          desc=f"Inter-VLAN traffic routed by {ROUTER}. Traffic between two devices on the same VLAN stays on the switch and isn't seen."),
    table("Countries", f"""
        SELECT remote_country AS cc, sumIf(bytes, direction = 'in') AS down, sumIf(bytes, direction = 'out') AS up,
               uniqExact(if(direction = 'in', dst_mac, src_mac)) AS devices
        FROM netsight.flows_raw WHERE direction IN ('in', 'out')
          AND if(direction = 'in', dst_vlan, src_vlan) IN {V} AND $__timeFilter(ts)
        GROUP BY cc ORDER BY down + up DESC""", grid(8, 24, 8, 9)),
    table("New devices (first seen in the last 7 days)", f"""
        SELECT mac, any(host) AS name, any(vlan) AS vlan_name, min(day) AS first_seen, sum(queries) AS lookups
        FROM netsight.dns_1d WHERE mac != '' GROUP BY mac HAVING first_seen >= today() - 7 AND vlan_name IN {V}
        ORDER BY first_seen DESC""", grid(16, 24, 8, 9), link_col="mac",
          desc="Everything is 'new' during the first week of collection."),
    table(f"Encrypted DNS that skips {ROUTER}", f"""
        SELECT src_mac AS mac, any(src_host) AS name, any(src_vlan) AS vlan,
               {PLAIN_IP.format('dst_ip')} AS resolver, dst_port AS port, count() AS flows, max(ts) AS last_seen
        FROM netsight.flows_raw WHERE direction = 'out' AND src_vlan IN {V} AND $__timeFilter(ts)
          AND (dst_port = 853 OR (dst_port = 443 AND {PLAIN_IP.format('dst_ip')} IN {DOH_IPS}))
        GROUP BY mac, resolver, port ORDER BY flows DESC LIMIT 100""", grid(0, 33, 24, 8), link_col="mac",
          desc="DNS-over-TLS (853) anywhere, or HTTPS to well-known public DoH resolvers. These lookups never reach "
               "your resolver or DNS blocker, so their domains are invisible here."),
]

# ── Search ──────────────────────────────────────────────────────────────────────────────────
Q = "'${q}'"
SEARCH_VAR = {"type": "textbox", "name": "q", "label": "Domain, IP, ASN or country",
              "query": "", "current": {"text": "", "value": ""}}
LOCAL_MAC = "if(direction = 'in', dst_mac, src_mac)"
LOCAL_HOST = "if(direction = 'in', dst_host, src_host)"
LOCAL_VLAN = "if(direction = 'in', dst_vlan, src_vlan)"

search_panels = [
    text("Type part of a **domain** (`netflix`), an **IP** (`52.94.236.248`), an **ASN** (`2906` or `netflix`), "
         "or a **country code** (`CN`). Click a MAC to open that device.", grid(0, 0, 24, 2)),
    table("Who looked it up", f"""
        SELECT client_mac AS mac, any(client_host) AS name, any(vlan) AS vlan, count() AS lookups,
               groupUniqArray(5)(query) AS examples, min(ts) AS first_seen, max(ts) AS last_seen
        FROM netsight.dns_raw WHERE {Q} != '' AND positionCaseInsensitive(query, {Q}) > 0 AND $__timeFilter(ts)
        GROUP BY mac ORDER BY lookups DESC LIMIT 200""", grid(0, 2, 12, 11), link_col="mac"),
    table("Who connected to the IPs it resolved to", f"""
        SELECT {LOCAL_MAC} AS mac, any({LOCAL_HOST}) AS name, any({LOCAL_VLAN}) AS vlan,
               sumIf(bytes, direction = 'in') AS down, sumIf(bytes, direction = 'out') AS up, count() AS flows, max(ts) AS last_seen
        FROM netsight.flows_raw
        WHERE {Q} != '' AND direction IN ('in', 'out') AND $__timeFilter(ts) AND remote_ip IN (
          SELECT DISTINCT toIPv6(a) FROM netsight.dns_raw ARRAY JOIN answers AS a
          WHERE positionCaseInsensitive(query, {Q}) > 0 AND $__timeFilter(ts) AND (isIPv4String(a) OR isIPv6String(a)))
        GROUP BY mac ORDER BY down + up DESC LIMIT 200""", grid(12, 2, 12, 11), link_col="mac"),
    table("Who talked to that IP / network / country", f"""
        SELECT {LOCAL_MAC} AS mac, any({LOCAL_HOST}) AS name, any({LOCAL_VLAN}) AS vlan,
               any(remote_as_name) AS network, sumIf(bytes, direction = 'in') AS down, sumIf(bytes, direction = 'out') AS up,
               count() AS flows, max(ts) AS last_seen
        FROM netsight.flows_raw
        WHERE {Q} != '' AND direction IN ('in', 'out') AND $__timeFilter(ts) AND (
          remote_ip = toIPv6OrDefault({Q}) OR toString(remote_asn) = {Q} OR remote_country = upper({Q})
          OR positionCaseInsensitive(remote_as_name, {Q}) > 0)
        GROUP BY mac ORDER BY down + up DESC LIMIT 200""", grid(0, 13, 24, 10), link_col="mac"),
    series("Lookups over time", f"""
        SELECT $__timeInterval(ts) AS time, vlan, count() AS lookups FROM netsight.dns_raw
        WHERE {Q} != '' AND positionCaseInsensitive(query, {Q}) > 0 AND $__timeFilter(ts)
        GROUP BY time, vlan ORDER BY time""", grid(0, 23, 24, 7), unit="short", stack=True),
]


# ── Flow map (Business Charts / Apache ECharts) ─────────────────────────────────────────────
# Remote side named by the hostname each device actually looked up (flows_raw.remote_name, with a
# query-time fallback to the any-device answer dictionary for flows stamped before v2).
ECHARTS = "volkovlabs-echarts-panel"
FM_URL = "/d/netsight-flowmap/netsight-flowmap"
GROUP_VAR = {
    "type": "custom", "name": "group", "label": "Group remote side by", "multi": False, "includeAll": False,
    "query": "hostname : name,domain : domain,network (ASN) : network,country : country,port : port",
    "current": {"text": "hostname", "value": "name"},
    "options": [],
}
TOP_VAR = {"type": "custom", "name": "top", "label": "Top N", "query": "10,20,40,80",
           "current": {"text": "20", "value": "20"}, "options": []}
FOCUS_VAR = {"type": "textbox", "name": "focus", "label": "Isolate device (MAC)", "query": "",
             "current": {"text": "", "value": ""}}
SERVICE_VAR = {"type": "textbox", "name": "service", "label": "Isolate remote", "query": "",
               "current": {"text": "", "value": ""}}

NAME_EXPR = ("if(remote_name != '', remote_name, "
             "dictGetOrDefault('netsight.answer_by_ip', 'name', tuple(remote_ip), ''))")
BASE_CTE = f"""
  base AS (
    SELECT
      if(direction = 'in', dst_mac, src_mac) AS mac,
      if(direction = 'in', dst_host, src_host) AS host0,
      if(direction = 'in', dst_vlan, src_vlan) AS vlan,
      {NAME_EXPR} AS rname,
      replaceOne(toString(remote_ip), '::ffff:', '') AS rip,
      multiIf(
        '${{group}}' = 'domain',  if(rname != '', if(cutToFirstSignificantSubdomain(rname) != '', cutToFirstSignificantSubdomain(rname), rname), if(remote_as_name != '', remote_as_name, rip)),
        '${{group}}' = 'network', if(remote_as_name != '', remote_as_name, 'unknown network'),
        '${{group}}' = 'country', if(remote_country != '', remote_country, '??'),
        '${{group}}' = 'port',    concat(proto, '/', toString(if(direction = 'out', dst_port, src_port))),
        if(rname != '', rname, rip)) AS svc,
      if(direction = 'in', bytes, 0) AS down,
      if(direction = 'out', bytes, 0) AS up
    FROM netsight.flows_raw
    WHERE direction IN ('in', 'out') AND $__timeFilter(ts) AND vlan IN (${{vlan:singlequote}})
  ),
  f AS (
    SELECT *, netsight_short_host(dictGetOrDefault('netsight.mac_name', 'host', tuple(mac), if(host0 != '', host0, mac))) AS dlabel
    FROM base
    WHERE ('${{focus}}' = '' OR mac = '${{focus}}') AND ('${{service}}' = '' OR svc = '${{service}}')
  )"""


def label_sql(mac_col, host_col):
    """Readable device label; the router's own addresses show as its name (site.toml router_name)."""
    return f"netsight_device_label({mac_col}, {host_col})"


SANKEY_SQL = f"""
WITH {BASE_CTE},
  top_dev AS (SELECT mac FROM f GROUP BY mac ORDER BY sum(down + up) DESC LIMIT ${{top}}),
  top_svc AS (SELECT svc FROM f GROUP BY svc ORDER BY sum(down + up) DESC LIMIT ${{top}}),
  g AS (
    SELECT vlan,
           if(mac IN (SELECT mac FROM top_dev), mac, '_other') AS dev,
           if(svc IN (SELECT svc FROM top_svc), svc, '_other') AS s,
           any(dlabel) AS dl, sum(down) AS dn, sum(up) AS u
    FROM f GROUP BY vlan, dev, s
  )
SELECT * FROM (
  SELECT concat('v:', vlan) AS source, concat('d:', dev) AS target, vlan AS slabel,
         if(dev = '_other', 'other devices', any(dl)) AS tlabel, sum(dn) AS down, sum(u) AS up
  FROM g GROUP BY vlan, dev
  UNION ALL
  SELECT concat('d:', dev) AS source, concat('s:', s) AS target,
         if(dev = '_other', 'other devices', any(dl)) AS slabel,
         if(s = '_other', 'other remotes', s) AS tlabel, sum(dn) AS down, sum(u) AS up
  FROM g GROUP BY dev, s
)"""

GRAPH_SQL = f"""
WITH {BASE_CTE}
SELECT mac AS dev, any(dlabel) AS dlabel, any(vlan) AS dvlan, svc, sum(down) AS down, sum(up) AS up
FROM f GROUP BY dev, svc ORDER BY down + up DESC LIMIT ${{top}} * 6"""

INTERNAL_SQL = f"""
SELECT concat('a:', src_mac) AS source, concat('b:', dst_mac) AS target,
       any({label_sql('src_mac', 'src_host')}) AS slabel, any({label_sql('dst_mac', 'dst_host')}) AS tlabel,
       sum(bytes) AS down, toUInt64(0) AS up
FROM netsight.flows_raw
WHERE direction = 'internal' AND $__timeFilter(ts) AND src_mac != '' AND dst_mac != '' AND src_mac != dst_mac
  AND (src_vlan IN (${{vlan:singlequote}}) OR dst_vlan IN (${{vlan:singlequote}}))
  AND ('${{focus}}' = '' OR src_mac = '${{focus}}' OR dst_mac = '${{focus}}')
GROUP BY source, target ORDER BY down DESC LIMIT ${{top}} * 2"""

SHARED_SQL = f"""
WITH {BASE_CTE}
SELECT svc AS remote, uniqExact(mac) AS devices, sum(down) AS down, sum(up) AS up,
       arrayStringConcat(arraySlice(groupUniqArray(dlabel), 1, 12), ', ') AS who
FROM f GROUP BY svc HAVING devices >= 2 ORDER BY devices DESC, down + up DESC LIMIT 200"""

# Shared JS helpers (no template literals: keep ${...} away from Grafana interpolation).
JS_COMMON = r"""
const s = context.panel.data.series[0];
const theme = context.grafana.theme;
const text = theme.colors.text.primary, dim = theme.colors.text.secondary;
const loc = context.grafana.locationService;
if (!s || !s.fields.length) { return { title: { text: 'No flows in this range', left: 'center', top: 'middle', textStyle: { color: dim, fontSize: 14 } } }; }
const col = (n) => { const f = s.fields.find((x) => x.name === n); return f ? Array.from(f.values.buffer || f.values) : []; };
const fmt = (b) => { const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0; b = Number(b); while (b >= 1000 && i < u.length - 1) { b /= 1000; i++; } return b.toFixed(b < 10 && i ? 1 : 0) + ' ' + u[i]; };
const PALETTE = __PALETTE__;
const REMOTE = theme.isDark ? '#9aa7b4' : '#5f6b78';
const vcolor = (v) => PALETTE[v] || '#7f8c99';
const esc = (v) => String(v == null ? '' : v).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
context.panel.chart.off('click');
"""

JS_COMMON = JS_COMMON.replace("__PALETTE__", PALETTE_JS)
SANKEY_JS = JS_COMMON + r"""
const src = col('source'), tgt = col('target'), sl = col('slabel'), tl = col('tlabel'), dn = col('down'), up = col('up');
const labels = {}, color = {}, links = [];
for (let i = 0; i < src.length; i++) {
  labels[src[i]] = sl[i]; labels[tgt[i]] = tl[i];
  if (src[i].startsWith('v:')) { color[src[i]] = vcolor(sl[i]); color[tgt[i]] = vcolor(sl[i]); }
  const v = Number(dn[i]) + Number(up[i]);
  if (v > 0) links.push({ source: src[i], target: tgt[i], value: v, down: Number(dn[i]), up: Number(up[i]) });
}
const nodes = Object.keys(labels).map((n) => ({ name: n, itemStyle: { color: color[n] || REMOTE, borderWidth: 0 } }));
context.panel.chart.on('click', (p) => {
  if (p.dataType !== 'node') return;
  const n = p.name;
  if (n.endsWith('_other')) {
    // "other devices / other remotes": show more instead of isolating (Top-N 10 -> 20 -> 40 -> 80).
    const top = parseInt(context.grafana.replaceVariables('$' + '{top}'), 10) || 20;
    if (top < 80) loc.partial({ 'var-top': String(Math.min(top * 2, 80)) }, true);
    else context.grafana.notifySuccess(['Top-N is at its maximum (80)', 'Narrow the time range or isolate a VLAN to see the rest.']);
    return;
  }
  if (n.startsWith('d:')) loc.partial({ 'var-focus': n.slice(2) }, true);
  else if (n.startsWith('s:')) loc.partial({ 'var-service': labels[n] }, true);
  else if (n.startsWith('v:')) loc.partial({ 'var-vlan': labels[n] }, true);
});
return {
  backgroundColor: 'transparent',
  tooltip: {
    trigger: 'item', confine: true,
    formatter: (p) => p.dataType === 'edge'
      ? esc(labels[p.data.source]) + ' → ' + esc(labels[p.data.target]) + '<br/>↓ ' + fmt(p.data.down) + '  ↑ ' + fmt(p.data.up)
      : esc(labels[p.name]) + '<br/>' + fmt(p.value) + '<br/><span style="opacity:.7">' + (p.name.endsWith('_other') ? 'click to show more' : 'click to isolate') + '</span>',
  },
  series: [{
    type: 'sankey', left: 8, right: 190, top: 8, bottom: 8, nodeWidth: 12, nodeGap: 6,
    nodeAlign: 'justify', layoutIterations: 48, draggable: true,
    data: nodes, links: links,
    emphasis: { focus: 'adjacency' },
    lineStyle: { color: 'gradient', curveness: 0.5, opacity: 0.32 },
    label: { color: text, fontSize: 11, formatter: (p) => labels[p.name] },
  }],
};
"""

GRAPH_JS = JS_COMMON + r"""
const dev = col('dev'), dl = col('dlabel'), dv = col('dvlan'), svc = col('svc'), dn = col('down'), up = col('up');
const nodes = {}, edges = [], vl = new Set();
let maxEdge = 1, maxNode = 1;
for (let i = 0; i < dev.length; i++) {
  const v = Number(dn[i]) + Number(up[i]);
  const a = 'd:' + dev[i], b = 's:' + svc[i];
  nodes[a] = nodes[a] || { id: a, name: dl[i], kind: 'device', vlan: dv[i], total: 0, peers: 0 };
  nodes[b] = nodes[b] || { id: b, name: svc[i], kind: 'remote', total: 0, peers: 0 };
  nodes[a].total += v; nodes[b].total += v; nodes[a].peers++; nodes[b].peers++;
  vl.add(dv[i]);
  edges.push({ source: a, target: b, value: v, down: Number(dn[i]), up: Number(up[i]) });
  maxEdge = Math.max(maxEdge, v);
}
Object.values(nodes).forEach((n) => { maxNode = Math.max(maxNode, n.total); });
const cats = Array.from(vl).sort().map((v) => ({ name: v, itemStyle: { color: vcolor(v) } }));
cats.push({ name: 'remote', itemStyle: { color: REMOTE } });
const catIdx = (n) => n.kind === 'remote' ? cats.length - 1 : cats.findIndex((c) => c.name === n.vlan);
const data = Object.values(nodes).map((n) => ({
  id: n.id, name: n.name, value: n.total, peers: n.peers, kind: n.kind, category: catIdx(n),
  symbol: n.kind === 'remote' ? 'roundRect' : 'circle',
  symbolSize: 8 + 40 * Math.sqrt(n.total / maxNode) + (n.kind === 'remote' ? 3 * Math.min(n.peers, 8) : 0),
  label: { show: n.kind === 'device' || n.peers >= 2 || n.total > maxNode * 0.15 },
}));
const links = edges.map((e) => Object.assign(e, { lineStyle: { width: 1 + 9 * Math.sqrt(e.value / maxEdge), opacity: 0.45 } }));
context.panel.chart.on('click', (p) => {
  if (p.dataType !== 'node') return;
  if (p.data.kind === 'device') loc.partial({ 'var-focus': p.data.id.slice(2) }, true);
  else loc.partial({ 'var-service': p.data.name }, true);
});
return {
  backgroundColor: 'transparent',
  legend: { data: cats.map((c) => c.name), textStyle: { color: dim }, top: 0, type: 'scroll' },
  tooltip: {
    confine: true,
    formatter: (p) => p.dataType === 'edge'
      ? esc(nodes[p.data.source].name) + ' ↔ ' + esc(nodes[p.data.target].name) + '<br/>↓ ' + fmt(p.data.down) + '  ↑ ' + fmt(p.data.up)
      : esc(p.data.name) + '<br/>' + fmt(p.data.value) + (p.data.kind === 'remote' ? '<br/>' + p.data.peers + ' device(s)' : '') + '<br/><span style="opacity:.7">click to isolate</span>',
  },
  series: [{
    type: 'graph', layout: 'force', roam: true, draggable: true, top: 30,
    data: data, links: links, categories: cats,
    force: { repulsion: 160, edgeLength: [40, 180], gravity: 0.06, friction: 0.15 },
    emphasis: { focus: 'adjacency', lineStyle: { opacity: 0.9 } },
    label: { color: text, fontSize: 10, position: 'right' },
    lineStyle: { color: 'source', curveness: 0.12 },
  }],
};
"""


def echart(title, sql, js, pos, desc=""):
    return {
        "type": ECHARTS, "title": title, "description": desc, "datasource": DS, "gridPos": pos,
        "targets": q(sql),
        "options": {"renderer": "canvas", "editorMode": "code", "map": "none",
                    "editor": {"format": "auto", "height": 600}, "getOption": js.strip()},
    }


SHARED_LINK = FM_URL + "?${group:queryparam}&${vlan:queryparam}&${top:queryparam}&var-service=${__value.raw}&${__url_time_range}"

flowmap_panels = [
    text("**Band / line width = bytes.** Click a VLAN, device or remote to isolate it (clears with the "
         "*Isolate* boxes above). Remote names are the hostnames devices actually looked up. To drill into "
         f"any device, remote or flow, use the **[Netsight Investigator]({INV_BASE})**.", grid(0, 0, 24, 2)),
    echart("Who uses what — VLAN → device → remote", SANKEY_SQL, SANKEY_JS, grid(0, 2, 24, 16),
           desc="Top-N devices and remotes by bytes; the rest are folded into 'other'."),
    echart("Service map — shared remotes become hubs", GRAPH_SQL, GRAPH_JS, grid(0, 18, 16, 18),
           desc="Circles are devices (colored by VLAN); rounded squares are remotes, grown by how many devices use them. "
                "Hover to highlight neighbors; drag / scroll to explore."),
    {**table("Shared remotes (used by 2+ devices)", SHARED_SQL, grid(16, 18, 8, 18)),
     "fieldConfig": {"defaults": {"custom": {"align": "auto", "cellOptions": {"type": "auto"}}}, "overrides": [
         {"matcher": {"id": "byRegexp", "options": BYTES_COLS}, "properties": [{"id": "unit", "value": "decbytes"}]},
         {"matcher": {"id": "byName", "options": "remote"},
          "properties": [{"id": "links", "value": [{"title": "Isolate this remote", "url": SHARED_LINK}]}]}]}},
    echart("Inside the house — device → device (between VLANs)", INTERNAL_SQL, SANKEY_JS.replace(
        "if (src[i].startsWith('v:')) { color[src[i]] = vcolor(sl[i]); color[tgt[i]] = vcolor(sl[i]); }", ""),
           grid(0, 36, 24, 14),
           desc=f"Traffic routed by {ROUTER} between devices on different VLANs. Same-VLAN traffic stays on the switch and isn't visible."),
]


# ── Crypto (TLS / SSH handshakes from Zeek; optional) ───────────────────────────────────────
# Grading lives in schema.sql (netsight_tls_risk / _issue / _pq, netsight_ssh_*, netsight_cert_issue).
TLS_V = f"(vlan IN {V} OR server_vlan IN {V})"
TLS_RISK = "netsight_tls_risk(version, cipher, curve)"
TLS_ISSUE = "netsight_tls_issue(version, cipher, curve)"
SSH_ARGS = "version, kex_alg, cipher_alg, mac_alg, host_key_alg"
RISK_RANK = "indexOf(['broken', 'failed', 'weak', 'legacy', 'ok', 'unknown'], {})"
DEVICE_NAME = "netsight_short_host(dictGetOrDefault('netsight.mac_name', 'host', tuple({m}), if({h} != '', {h}, {m})))"
SERVER = "if(server_name != '', server_name, replaceOne(toString(server_ip), '::ffff:', ''))"
TLS_VERSION_NAME = ("transform(version, ['TLSv13', 'TLSv12', 'TLSv11', 'TLSv10', 'SSLv3', 'SSLv2', 'DTLSv12', 'DTLSv10'], "
                    "['TLS 1.3', 'TLS 1.2', 'TLS 1.1', 'TLS 1.0', 'SSL 3', 'SSL 2', 'DTLS 1.2', 'DTLS 1.0'], "
                    "if(version = '', 'no handshake seen', version))")
# Services that send their contents (often logins) unencrypted, by the port they listen on. A guess from
# the port alone: something else can run there, and some of these can upgrade to TLS (STARTTLS).
PLAINTEXT_PORTS = {21: "FTP", 23: "Telnet", 69: "TFTP", 80: "HTTP", 110: "POP3", 143: "IMAP", 161: "SNMP",
                   389: "LDAP", 512: "rexec", 513: "rlogin", 514: "rsh", 1883: "MQTT", 5900: "VNC"}
PT_KEYS = "[" + ", ".join(str(p) for p in PLAINTEXT_PORTS) + "]"
PT_NAMES = "[" + ", ".join(f"'{n}'" for n in PLAINTEXT_PORTS.values()) + "]"

crypto_panels = [
    text("What each device's **TLS and SSH handshakes** negotiated, as the sensor saw them (Zeek `ssl.log` / "
         "`ssh.log`). **broken** = SSL, NULL/export/RC4/DES/3DES suites, SSH-1; **weak** = TLS 1.0/1.1, RSA key "
         "exchange (no forward secrecy), SHA-1 SSH key exchange or host keys; **legacy** = CBC suites. "
         "This shows what was *used*, not everything a server would accept (a server that still allows TLS 1.0 "
         "looks fine while every client picks 1.3). TLS 1.3 encrypts certificates, so the certificate table "
         "only covers TLS 1.2 and older. Traffic between two devices on the same VLAN isn't seen.",
         grid(0, 0, 24, 3)),
    stat("TLS connections", f"SELECT count() FROM netsight.tls_raw WHERE {TLS_V} AND $__timeFilter(ts)", grid(0, 3, 4, 4)),
    stat("TLS 1.3", f"SELECT countIf(version = 'TLSv13') / countIf(version != '') FROM netsight.tls_raw "
         f"WHERE {TLS_V} AND $__timeFilter(ts)", grid(4, 3, 4, 4), "percentunit",
         desc="Share of handshakes (with a server reply) that settled on TLS 1.3."),
    stat("Post-quantum key exchange", f"SELECT countIf(netsight_tls_pq(curve)) / countIf(version != '') FROM netsight.tls_raw "
         f"WHERE {TLS_V} AND $__timeFilter(ts)", grid(8, 3, 4, 4), "percentunit",
         desc="Share of TLS handshakes whose key exchange was a post-quantum hybrid (X25519MLKEM768): "
              "safe against record-now-decrypt-later."),
    stat("Devices on weak/broken TLS", f"SELECT uniqExactIf(client_mac, {TLS_RISK} IN ('broken', 'weak')) "
         f"FROM netsight.tls_raw WHERE vlan IN {V} AND client_mac != '' AND $__timeFilter(ts)", grid(12, 3, 4, 4),
         desc="Devices on your networks that made at least one weak or broken TLS connection."),
    stat("Weak/broken TLS connections", f"SELECT countIf({TLS_RISK} IN ('broken', 'weak')) FROM netsight.tls_raw "
         f"WHERE {TLS_V} AND $__timeFilter(ts)", grid(16, 3, 4, 4)),
    stat("Weak/broken SSH", f"SELECT countIf(netsight_ssh_risk({SSH_ARGS}) IN ('broken', 'weak', 'failed')) "
         f"FROM netsight.ssh_raw WHERE {TLS_V} AND $__timeFilter(ts)", grid(20, 3, 4, 4),
         desc="SSH sessions with broken or weak algorithms, or whose algorithm negotiation failed."),
    series("TLS versions", f"""
        SELECT $__timeInterval(ts) AS time, {TLS_VERSION_NAME} AS v, count() AS conns FROM netsight.tls_raw
        WHERE {TLS_V} AND $__timeFilter(ts) GROUP BY time, v ORDER BY time""", grid(0, 7, 12, 8), unit="short", stack=True),
    series("Key exchange", f"""
        SELECT $__timeInterval(ts) AS time,
               multiIf(netsight_tls_pq(curve), 'post-quantum hybrid', cipher = '', 'no server reply',
                       netsight_tls_kx(cipher, curve, resumed)) AS kx, count() AS conns
        FROM netsight.tls_raw WHERE {TLS_V} AND $__timeFilter(ts) GROUP BY time, kx ORDER BY time""",
           grid(12, 7, 12, 8), unit="short", stack=True,
           desc="The key exchange each TLS handshake used: the group (curve) when one was negotiated, else what the "
                "suite says (RSA key transport = no forward secrecy, finite-field DHE, a resumed session). Classic "
                "x25519/secp256r1 are fine today; post-quantum hybrids also protect against future quantum decryption "
                "of recorded traffic."),
    table("Devices using old crypto (TLS)", f"""
        SELECT client_mac AS mac, any({DEVICE_NAME.format(m='client_mac', h='client_host')}) AS name, any(vlan) AS vlan_name,
               {TLS_RISK} AS risk, {TLS_ISSUE} AS issue,
               arrayStringConcat(groupUniqArray({TLS_VERSION_NAME}), ', ') AS versions,
               arrayStringConcat(groupUniqArray(4)(cipher), ', ') AS ciphers,
               arrayStringConcat(groupUniqArray(6)({SERVER}), ', ') AS servers,
               count() AS conns, max(ts) AS last_seen
        FROM netsight.tls_raw
        WHERE vlan IN {V} AND client_mac != '' AND $__timeFilter(ts) AND {TLS_RISK} IN ('broken', 'weak', 'legacy')
        GROUP BY mac, risk, issue ORDER BY {RISK_RANK.format('risk')}, conns DESC LIMIT 200""",
          grid(0, 15, 24, 9), link_col="mac",
          desc="One row per device and problem. Click a MAC to open the device. The servers column shows what it "
               "was talking to (the name it asked for, else the address): an old library in one app, or the whole device?"),
    table("Servers that negotiated old TLS", f"""
        SELECT {SERVER} AS server, replaceOne(toString(any(server_ip)), '::ffff:', '') AS address, any(server_port) AS port,
               if(any(server_vlan) != '', concat('yours (', any(server_vlan), ')'), 'internet') AS where,
               {TLS_RISK} AS risk, {TLS_ISSUE} AS issue,
               arrayStringConcat(groupUniqArray({TLS_VERSION_NAME}), ', ') AS versions,
               arrayStringConcat(groupUniqArray(3)(cipher), ', ') AS ciphers,
               uniqExact(client_mac) AS devices, count() AS conns, max(ts) AS last_seen
        FROM netsight.tls_raw
        WHERE {TLS_V} AND $__timeFilter(ts) AND {TLS_RISK} IN ('broken', 'weak', 'legacy')
        GROUP BY server, risk, issue ORDER BY {RISK_RANK.format('risk')}, devices DESC, conns DESC LIMIT 200""",
          grid(0, 24, 14, 10),
          desc="The client and the server agree on the version and cipher, so a weak result means at least one side "
               "is old. When the same server shows up as ok for other devices, it's the client."),
    table("Your own TLS servers", f"""
        SELECT replaceOne(toString(server_ip), '::ffff:', '') AS address,
               netsight_device_label(dictGetOrDefault('netsight.ip_device', 'mac', tuple(server_ip), ''),
                                     dictGetOrDefault('netsight.ip_device', 'host', tuple(server_ip), '')) AS name,
               any(server_vlan) AS vlan, server_port AS port,
               arrayStringConcat(arraySort(groupUniqArray({TLS_VERSION_NAME})), ', ') AS versions,
               arrayElement(arraySort(x -> {RISK_RANK.format('x')}, groupUniqArray({TLS_RISK})), 1) AS worst,
               uniqExact(client_mac) AS clients, count() AS conns
        FROM netsight.tls_raw WHERE server_vlan IN {V} AND $__timeFilter(ts)
        GROUP BY server_ip, server_port ORDER BY {RISK_RANK.format('worst')}, conns DESC LIMIT 200""",
          grid(14, 24, 10, 10),
          desc="TLS services on your own networks (NAS, printer, router and camera web UIs) and the best/worst they "
               "negotiated. To see everything one of them still accepts, scan it: "
               "nmap --script ssl-enum-ciphers -p <port> <address>."),
    table("Cipher suites", f"""
        SELECT {TLS_VERSION_NAME} AS v, if(cipher = '', '(none)', cipher) AS suite, {TLS_RISK} AS risk, {TLS_ISSUE} AS issue,
               count() AS conns, uniqExact(client_mac) AS devices
        FROM netsight.tls_raw WHERE {TLS_V} AND $__timeFilter(ts)
        GROUP BY v, suite, risk, issue ORDER BY {RISK_RANK.format('risk')}, conns DESC LIMIT 200""", grid(0, 34, 14, 9)),
    table("Key exchange: who uses what", f"""
        SELECT netsight_tls_kx(cipher, curve, resumed) AS key_exchange, netsight_tls_pq(curve) AS post_quantum,
               netsight_tls_kx_risk(cipher, curve, resumed) AS risk, netsight_tls_kx_issue(cipher, curve, resumed) AS issue,
               count() AS conns, uniqExact(client_mac) AS devices,
               arrayStringConcat(groupUniqArrayIf(4)({DEVICE_NAME.format(m='client_mac', h='client_host')},
                   risk != 'ok' AND client_mac != ''), ', ') AS who
        FROM netsight.tls_raw WHERE {TLS_V} AND $__timeFilter(ts) AND cipher != ''
        GROUP BY key_exchange, post_quantum, risk, issue ORDER BY {RISK_RANK.format('risk')}, conns DESC LIMIT 100""",
          grid(14, 34, 10, 9),
          desc="The group (curve) when one was negotiated, else what the suite says: RSA key transport (no forward "
               "secrecy: the secret is encrypted to the certificate's key), finite-field DHE (its size isn't logged), "
               "a resumed session (keys from an earlier handshake). who = devices, for anything not ok."),
    series("Weak and broken TLS per day (13 months)", f"""
        SELECT toDateTime(day) AS time, netsight_tls_issue(version, cipher, curve) AS issue, sum(conns) AS conns
        FROM netsight.tls_1d
        WHERE day >= toDate($__fromTime) AND day <= toDate($__toTime) AND (vlan IN {V} OR server_vlan IN {V})
          AND netsight_tls_risk(version, cipher, curve) IN ('broken', 'weak')
        GROUP BY time, issue ORDER BY time""", grid(0, 43, 24, 7), unit="short", stack=True,
           desc="From the daily rollup, which keeps 13 months: widen the time range to see a trend."),
    table("SSH sessions", f"""
        SELECT {DEVICE_NAME.format(m='client_mac', h='client_host')} AS device, client_mac AS mac,
               replaceOne(toString(server_ip), '::ffff:', '') AS server_addr, server_port AS port,
               netsight_ssh_risk({SSH_ARGS}) AS risk, netsight_ssh_issue({SSH_ARGS}) AS issue,
               any(client) AS client_software, any(server) AS server_software,
               kex_alg AS kex, cipher_alg AS cipher, any(mac_alg) AS integrity, any(host_key_alg) AS host_key,
               count() AS sessions, max(ts) AS last_seen
        FROM netsight.ssh_raw WHERE {TLS_V} AND $__timeFilter(ts)
        GROUP BY device, mac, server_addr, port, risk, issue, kex_alg, cipher_alg
        ORDER BY {RISK_RANK.format('risk')}, sessions DESC LIMIT 200""", grid(0, 50, 24, 9), link_col="mac",
          desc="Every SSH session the sensor saw, worst first. mlkem768x25519 / sntrup761x25519 key exchange is "
               "post-quantum. 'negotiation failed' usually means one side is too old for the other."),
    table("Certificates (TLS 1.2 and older)", f"""
        SELECT c.subject AS subject, c.issuer AS issuer, concat(c.key_type, ' ', toString(c.key_length)) AS key,
               c.sig_alg AS signature, c.not_after AS expires,
               netsight_cert_issue(c.key_type, c.key_length, c.sig_alg, c.is_ca, c.not_after, toDateTime(t.last_seen)) AS issue,
               t.servers AS servers, t.devices AS devices, t.conns AS conns
        FROM (
          SELECT cert_fp, arrayStringConcat(groupUniqArray(4)({SERVER}), ', ') AS servers,
                 uniqExact(client_mac) AS devices, count() AS conns, max(ts) AS last_seen
          FROM netsight.tls_raw WHERE cert_fp != '' AND {TLS_V} AND $__timeFilter(ts) GROUP BY cert_fp
        ) AS t
        INNER JOIN (SELECT * FROM netsight.x509_raw FINAL) AS c ON c.fingerprint = t.cert_fp
        ORDER BY issue = '', conns DESC LIMIT 200""", grid(0, 59, 24, 9),
          desc="Server certificates from handshakes the sensor could read (TLS 1.3 hides them). Flags MD5/SHA-1 "
               "signatures, RSA under 2048 bits, DSA, small EC keys, and certificates already expired when used."),
    table("Unencrypted protocols (by port)", f"""
        SELECT src_mac AS mac, any({DEVICE_NAME.format(m='src_mac', h='src_host')}) AS name, any(src_vlan) AS vlan,
               concat(transform(dst_port, {PT_KEYS}, {PT_NAMES}, ''), ' (', proto, '/', toString(dst_port), ')') AS protocol,
               if(direction = 'internal', 'your network', 'internet') AS to_where,
               arrayStringConcat(groupUniqArray(5)(if(direction = 'internal', netsight_device_label(dst_mac, dst_host),
                   if(remote_name != '', remote_name, {PLAIN_IP.format('remote_ip')}))), ', ') AS servers,
               count() AS flows, sum(bytes) AS bytes, max(ts) AS last_seen
        FROM netsight.flows_raw
        WHERE direction IN ('out', 'internal') AND src_vlan IN {V} AND has({PT_KEYS}, dst_port)
          AND (upper(proto) = 'UDP') = (dst_port IN (69, 161)) AND $__timeFilter(ts)
        GROUP BY mac, protocol, to_where ORDER BY flows DESC LIMIT 200""", grid(0, 68, 24, 9), link_col="mac",
          desc="No crypto at all: connections to ports of protocols that send their contents in the clear (FTP, "
               "Telnet, HTTP, POP3/IMAP without TLS, SNMP v1/v2, LDAP, rsh, MQTT, VNC). From flow records, so a "
               "guess by port; HTTP is usually harmless (redirects, OS checks), the rest deserves a look."),
]

# The scorecard: every check, zero rows included. Same list as investigator/server.py's TLS_CHECKS /
# CERT_CHECKS / SSH_CHECKS (tests/test_crypto.py checks they agree). (area, check, condition, level)
TLS_CHECKS = [
    ("TLS version", "TLS 1.3", "version = 'TLSv13'", "good"),
    ("TLS version", "TLS 1.2", "version = 'TLSv12'", "info"),
    ("TLS version", "TLS 1.0 / 1.1 (deprecated)", "version IN ('TLSv10', 'TLSv11', 'DTLSv10')", "bad"),
    ("TLS version", "SSL 2 / 3 (broken)", "version IN ('SSLv2', 'SSLv3')", "bad"),
    ("TLS version", "No server reply (nothing negotiated)", "cipher = ''", "info"),
    ("TLS version", "Over UDP: QUIC / DTLS (always TLS 1.3 for QUIC)", "transport = 'udp'", "info"),
    ("Cipher suite", "Broken: NULL, export, anonymous, RC4, DES/3DES, MD5", "netsight_tls_broken_cipher(cipher)", "bad"),
    ("Cipher suite", "No forward secrecy (RSA or static DH key exchange)", "netsight_tls_no_fs(cipher)", "bad"),
    ("Cipher suite", "CBC mode", "netsight_tls_cbc(cipher)", "legacy"),
    ("Cipher suite", "AEAD (GCM, ChaCha20-Poly1305, CCM)", "match(cipher, 'GCM|CHACHA20|CCM')", "good"),
    ("Key exchange", "Post-quantum hybrid (ML-KEM)", "netsight_tls_pq(curve)", "good"),
    ("Key exchange", "Classical only (x25519, P-256, RSA, DHE): quantum-vulnerable, NIST disallows after 2035",
     "cipher != '' AND NOT netsight_tls_pq(curve)", "quantum"),
    ("Key exchange", "Small curve (under 256 bits)", "netsight_tls_small_curve(curve)", "bad"),
]
CERT_CHECKS = [
    ("Certificate", "RSA key under 2048 bits", "c.key_type = 'rsa' AND c.key_length < 2048", "bad"),
    ("Certificate", "DSA key", "c.key_type = 'dsa'", "bad"),
    ("Certificate", "EC key under 256 bits", "c.key_type = 'ecdsa' AND c.key_length < 256", "bad"),
    ("Certificate", "MD5 / MD2 signature", "match(c.sig_alg, '(?i)md5|md2')", "bad"),
    ("Certificate", "SHA-1 signature (not on a CA)", "NOT c.is_ca AND match(c.sig_alg, '(?i)sha1')", "bad"),
    ("Certificate", "Expired when used", "c.not_after < toDateTime(t.ts)", "bad"),
    ("Certificate", "RSA 2048-3071 bits (112-bit): NIST deprecates after 2030, disallows after 2035",
     "c.key_type = 'rsa' AND c.key_length >= 2048 AND c.key_length < 3072", "quantum"),
    ("Certificate", "RSA 3072+, ECDSA, EdDSA: quantum-vulnerable, NIST disallows after 2035",
     "(c.key_type = 'rsa' AND c.key_length >= 3072) OR (c.key_type = 'ecdsa' AND c.key_length >= 256) "
     "OR c.key_type IN ('ed25519', 'ed448')", "quantum"),
    ("Certificate", "Seen (TLS 1.2 and older)", "1", "info"),
]
# Other protocols (netsight.proto_crypto_raw; needs the sensor's SMB/Kerberos/NTLM/RDP/SNMP logs).
OTHER_CHECKS = [
    ("SMB", "SMB1 (broken: no integrity, the WannaCry-era protocol)", "protocol = 'smb' AND version = 'SMB1'", "bad"),
    ("SMB", "SMB 2.0 / 2.1 (no encryption support)", "protocol = 'smb' AND version IN ('2.0.2', '2.1', '2.x')", "legacy"),
    ("SMB", "SMB 3 without encryption (file contents in the clear)", "protocol = 'smb' AND startsWith(version, '3') AND algo != 'encrypted'", "legacy"),
    ("SMB", "SMB 3 encrypted", "protocol = 'smb' AND algo = 'encrypted'", "good"),
    ("SMB", "Unsigned and unencrypted (no tamper protection)", "protocol = 'smb' AND detail = 'unsigned' AND algo != 'encrypted' AND version != 'SMB1'", "legacy"),
    ("Windows auth", "Kerberos with RC4 or DES", "protocol = 'kerberos' AND match(algo, '(?i)rc4|des')", "bad"),
    ("Windows auth", "Kerberos with AES", "protocol = 'kerberos' AND match(algo, '(?i)aes')", "good"),
    ("Windows auth", "NTLM (relayable; Microsoft is retiring it)", "protocol = 'ntlm'", "legacy"),
    ("RDP", "Standard RDP security (no TLS)", "protocol = 'rdp' AND (upper(version) = 'RDP' OR (version = '' AND algo != ''))", "bad"),
    ("RDP", "RDP over TLS / CredSSP", "protocol = 'rdp' AND version != '' AND upper(version) != 'RDP'", "good"),
    ("SNMP", "SNMP v1 / v2c (community string in the clear)", "protocol = 'snmp' AND version IN ('1', '2c', '0', '2')", "bad"),
    ("SNMP", "SNMP v3", "protocol = 'snmp' AND version = '3'", "good"),
]
SSH_CHECKS = [
    ("SSH", "SSH-1", "version = 1", "bad"),
    ("SSH", "Broken cipher (arcfour, DES/3DES, blowfish, CAST, none)", "netsight_ssh_broken_cipher(cipher_alg)", "bad"),
    ("SSH", "SHA-1 key exchange", "netsight_ssh_sha1_kex(kex_alg)", "bad"),
    ("SSH", "SHA-1 host key signature (ssh-rsa, ssh-dss)", "netsight_ssh_sha1_hostkey(host_key_alg)", "bad"),
    ("SSH", "MD5 / SHA-1 / 96-bit MAC", "netsight_ssh_weak_mac(mac_alg, cipher_alg)", "bad"),
    ("SSH", "CBC cipher", "netsight_ssh_cbc(cipher_alg)", "legacy"),
    ("SSH", "Algorithm negotiation failed", "netsight_ssh_failed(kex_alg, host_key_alg)", "bad"),
    ("SSH", "Post-quantum key exchange", "netsight_ssh_pq(kex_alg)", "good"),
    ("SSH", "Classical key exchange: quantum-vulnerable, NIST disallows after 2035",
     "kex_alg != '' AND NOT netsight_ssh_failed(kex_alg, host_key_alg) AND NOT netsight_ssh_pq(kex_alg)", "quantum"),
    ("SSH", "Classical host key (Ed25519, ECDSA, RSA): quantum-vulnerable, NIST disallows after 2035",
     "match(host_key_alg, '^(ssh-ed25519|ssh-ed448|ecdsa-|rsa-sha2|ssh-rsa|ssh-dss)')", "quantum"),
]
CERT_SRC = ("netsight.tls_raw AS t INNER JOIN (SELECT fingerprint, key_type, key_length, sig_alg, is_ca, not_after "
            "FROM netsight.x509_raw FINAL) AS c ON c.fingerprint = t.cert_fp")


def proto_risk_sql(checks):
    """(risk, issue) of a proto_crypto_raw row from OTHER_CHECKS, worst level first: bad -> 'weak',
    legacy -> 'legacy', good -> 'ok'; 'unknown' when no check matches. Conditions are constants."""
    order = {"bad": 0, "legacy": 1, "good": 2}
    risk = {"bad": "weak", "legacy": "legacy", "good": "ok"}
    arms = [f"{cond}, ('{risk[lvl]}', '{label}')" for _, label, cond, lvl in
            sorted((c for c in checks if c[3] in order), key=lambda c: order[c[3]])]
    return f"multiIf({', '.join(arms)}, ('unknown', ''))"


def scorecard_sql(n, checks, source, where):
    tuples = ", ".join(f"('{a}', '{c}', '{lvl}', countIf({cond}), uniqExactIf(client_mac, client_mac != '' AND ({cond})))"
                       for a, c, cond, lvl in checks)
    return (f"SELECT {n} AS grp, i, x.1 AS area, x.2 AS check, "
            f"multiIf(x.3 = 'bad', if(x.4 > 0, 'FOUND', 'none ✓'), x.3 = 'legacy', if(x.4 > 0, 'legacy', 'none ✓'), x.3 = 'quantum', if(x.4 > 0, 'quantum-vulnerable', 'none ✓'), x.3) AS status, "
            f"x.4 AS connections, x.5 AS devices "
            f"FROM (SELECT [{tuples}] AS xs FROM {source} WHERE {where}) ARRAY JOIN xs AS x, arrayEnumerate(xs) AS i")


SCORE_SQL = ("SELECT area, check, status, connections, devices FROM ("
             + scorecard_sql(1, TLS_CHECKS, "netsight.tls_raw", f"{TLS_V} AND $__timeFilter(ts)") + " UNION ALL "
             + scorecard_sql(2, CERT_CHECKS, CERT_SRC, f"{TLS_V} AND cert_fp != '' AND $__timeFilter(ts)") + " UNION ALL "
             + scorecard_sql(3, SSH_CHECKS, "netsight.ssh_raw", f"{TLS_V} AND $__timeFilter(ts)") + " UNION ALL "
             + scorecard_sql(4, OTHER_CHECKS, "netsight.proto_crypto_raw", f"{TLS_V} AND $__timeFilter(ts)")
             + ") ORDER BY grp, i")
scorecard = {**table("Scorecard (every check, zeros included)", SCORE_SQL, grid(0, 7, 24, 20),
                     desc="Every check, whether or not anything matched: 'none ✓' means none in range. Connections and "
                          "devices that matched each check. Certificates only from TLS 1.2 and older handshakes."),
             "fieldConfig": {"defaults": {"custom": {"align": "auto", "cellOptions": {"type": "auto"}}}, "overrides": [
                 {"matcher": {"id": "byName", "options": "status"}, "properties": [
                     {"id": "custom.cellOptions", "value": {"type": "color-text"}},
                     {"id": "mappings", "value": [{"type": "value", "options": {
                         "FOUND": {"color": "red", "index": 0}, "legacy": {"color": "yellow", "index": 1},
                         "quantum-vulnerable": {"color": "orange", "index": 3},
                         "none ✓": {"color": "green", "index": 2}}}]}]}]}}
# Reference sets over every network in range (not the VLAN picker): who else gets post-quantum from a server.
PQ_SERVERS = "(SELECT if(server_name != '', server_name, replaceOne(toString(server_ip), '::ffff:', '')) FROM netsight.tls_raw WHERE $__timeFilter(ts) AND netsight_tls_pq(curve))"
PQ_CLIENTS = "(SELECT client_mac FROM netsight.tls_raw WHERE $__timeFilter(ts) AND client_mac != '' AND netsight_tls_pq(curve))"
NONPQ_DEV_SQL = f"""
    SELECT client_mac AS mac, any({DEVICE_NAME.format(m='client_mac', h='client_host')}) AS name, any(vlan) AS vlan_name,
           countIf(cipher != '') AS handshakes, countIf(netsight_tls_pq(curve)) AS post_quantum,
           countIf(cipher != '' AND NOT netsight_tls_pq(curve)) AS classical_only,
           countIf(cipher != '' AND NOT netsight_tls_pq(curve) AND {SERVER} IN {PQ_SERVERS}) AS to_pq_capable_sites,
           multiIf(to_pq_capable_sites > 0 AND post_quantum = 0, 'device', to_pq_capable_sites > 0, 'some apps',
                   post_quantum = 0, 'untested', 'sites') AS who_lacks_it,
           arrayStringConcat(arraySlice(groupUniqArrayIf({SERVER}, cipher != '' AND NOT netsight_tls_pq(curve)), 1, 6), ', ') AS servers
    FROM netsight.tls_raw WHERE vlan IN {V} AND client_mac != '' AND $__timeFilter(ts)
    GROUP BY mac HAVING classical_only > 0
    ORDER BY indexOf(['device', 'some apps', 'untested', 'sites'], who_lacks_it), classical_only DESC LIMIT 200"""
NONPQ_SRV_SQL = f"""
    SELECT {SERVER} AS server, any(server_port) AS port,
           if(any(server_vlan) != '', concat('yours (', any(server_vlan), ')'), 'internet') AS where,
           arrayStringConcat(groupUniqArray(4)(if(curve = '', 'none', curve)), ', ') AS key_exchange,
           uniqExactIf(client_mac, client_mac != '') AS devices, count() AS conns,
           if(uniqExactIf(client_mac, client_mac IN {PQ_CLIENTS}) > 0, 'server', 'unclear') AS who_lacks_it
    FROM netsight.tls_raw WHERE {TLS_V} AND cipher != '' AND $__timeFilter(ts)
    GROUP BY server HAVING countIf(netsight_tls_pq(curve)) = 0 ORDER BY devices DESC, conns DESC LIMIT 200"""
# Make room under the stat row: everything from y=7 moves down by the scorecard's height, and by the
# non-post-quantum row's height after the key-exchange tables.
for _p in crypto_panels:
    if _p["gridPos"]["y"] >= 7:
        _p["gridPos"]["y"] += 20
    if _p["gridPos"]["y"] >= 43 + 20:
        _p["gridPos"]["y"] += 10
crypto_panels.insert(1, scorecard)
crypto_panels.append(table("Not post-quantum: devices (classical key exchange only)", NONPQ_DEV_SQL, grid(0, 63, 12, 10),
                           link_col="mac", desc="post_quantum = 0 means the device never used post-quantum key exchange "
                                               "in range: its TLS stack most likely lacks it."))
OTHER_SQL = f"""
    SELECT upper(protocol) AS proto_name, client_mac AS mac, any({DEVICE_NAME.format(m='client_mac', h='client_host')}) AS name,
           {PLAIN_IP.format('server_ip')} AS server, server_port AS port,
           {proto_risk_sql(OTHER_CHECKS)}.1 AS risk, {proto_risk_sql(OTHER_CHECKS)}.2 AS issue,
           version, algo, detail, count() AS conns, countIf(ok = 0) AS failed, max(ts) AS last_seen
    FROM netsight.proto_crypto_raw WHERE {TLS_V} AND $__timeFilter(ts)
    GROUP BY proto_name, protocol, mac, server, port, version, algo, detail
    ORDER BY indexOf(['weak', 'legacy', 'ok', 'unknown'], risk), conns DESC LIMIT 200"""
for _p in crypto_panels:   # room for the Other protocols table above Unencrypted protocols
    if _p["title"].startswith("Unencrypted protocols"):
        _p["gridPos"]["y"] += 10
crypto_panels.append(table("Other protocols (SMB, Kerberos, NTLM, RDP, SNMP)", OTHER_SQL, grid(0, 98, 24, 10), link_col="mac",
                           desc="Needs the sensor's SMB/Kerberos/NTLM/RDP/SNMP logs. SMB between two devices on one VLAN never "
                                "crosses the router, so it isn't seen."))
crypto_panels.append(table("Not post-quantum: servers (never negotiated it with anyone)", NONPQ_SRV_SQL, grid(12, 63, 12, 10),
                           desc="No device got post-quantum key exchange from these servers in range, so they most "
                                "likely don't offer it."))

device_panels.append(table("TLS and SSH (what this device negotiated)", f"""
    SELECT * FROM (
    SELECT 'TLS' AS kind, {SERVER} AS server, {TLS_VERSION_NAME} AS protocol, cipher, curve AS key_exchange,
           {TLS_RISK} AS risk, {TLS_ISSUE} AS issue, count() AS conns, max(ts) AS last_seen
    FROM netsight.tls_raw WHERE client_mac = {DEV} AND $__timeFilter(ts)
    GROUP BY server, version, cipher, curve
    UNION ALL
    SELECT 'SSH', replaceOne(toString(server_ip), '::ffff:', ''), concat('SSH-', toString(any(version))), cipher_alg, kex_alg,
           netsight_ssh_risk(any(version), kex_alg, cipher_alg, any(mac_alg), any(host_key_alg)),
           netsight_ssh_issue(any(version), kex_alg, cipher_alg, any(mac_alg), any(host_key_alg)), count(), max(ts)
    FROM netsight.ssh_raw WHERE client_mac = {DEV} AND $__timeFilter(ts)
    GROUP BY server_ip, cipher_alg, kex_alg
    ) ORDER BY {RISK_RANK.format('risk')}, conns DESC LIMIT 200""", grid(0, 56, 24, 10),
    desc="Needs Zeek TLS/SSH logs (README, 'TLS and SSH crypto'). Grading as on the Crypto dashboard."))


def write(name, dash):
    body = json.dumps(dash, indent=2)
    indented = "\n".join("    " + line for line in body.splitlines())
    path = os.path.join(OUT_DIR, f"dashboard-{name}.yaml")
    with open(path, "w") as f:
        f.write(
            f"# GENERATED by netsight dashboards/build.py — edit that, then re-run it.\n"
            f"apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: dashboard-{name}\n  namespace: monitoring\n"
            f"  labels:\n    grafana_dashboard: \"1\"\n  annotations:\n    argocd.argoproj.io/sync-wave: \"3\"\n"
            f"data:\n  {name}.json: |\n{indented}\n")
    print("wrote", path)


if __name__ == "__main__":
    write("netsight-overview", dashboard(
        "netsight-overview", "Netsight — Overview", overview_panels, [VLAN_VAR],
        desc="Per-VLAN traffic and DNS for the home network (ClickHouse, 45 days raw)."))
    write("netsight-device", dashboard(
        "netsight-device", "Netsight — Device", device_panels, [DEVICE_VAR], time_from="now-7d",
        desc="What one device has been doing: traffic, DNS, networks, peers.",
        links=[{"title": "Open in Investigator", "type": "link", "icon": "external link", "targetBlank": True,
                "url": INV + "&f=device:=:${device}&levels=device,domain,port"}]))
    write("netsight-search", dashboard(
        "netsight-search", "Netsight — Search", search_panels, [SEARCH_VAR], time_from="now-7d",
        desc="Which devices looked up or talked to a domain, IP, ASN or country."))
    write("netsight-flowmap", dashboard(
        "netsight-flowmap", "Netsight — Flow map", flowmap_panels, [VLAN_VAR, GROUP_VAR, TOP_VAR, FOCUS_VAR, SERVICE_VAR],
        time_from="now-6h", desc="Sankey + service map of who talks to what, sized by bytes."))
    write("netsight-crypto", dashboard(
        "netsight-crypto", "Netsight — Crypto", crypto_panels, [VLAN_VAR], time_from="now-7d",
        desc="TLS and SSH handshakes: versions, cipher suites, key exchange and certificates; who still uses old crypto."))
