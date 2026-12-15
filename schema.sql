-- Netsight schema. Idempotent: re-applied by the netsight-schema Job on every Argo sync.
-- Changing an existing table/MV needs an explicit ALTER (CREATE ... IF NOT EXISTS won't touch it).
--
-- Generic: nothing here is specific to one network. site.sql (rendered from site.toml by
-- scripts/render_site.py) runs first: it seeds vlan_subnets, vlan_v6_ids, device_names_manual and
-- address_names and defines the netsight_* functions used below (netsight_short_host, netsight_dns_blocked,
-- netsight_is_router, netsight_address_name, netsight_device_label).

CREATE DATABASE IF NOT EXISTS netsight;

-- Stand-in for a site.sql rendered before netsight_address_name existed: no listed addresses. A current
-- site.sql has already defined the real one (CREATE OR REPLACE), which this leaves alone.
CREATE FUNCTION IF NOT EXISTS netsight_address_name AS (device_id) -> '';

-- ── Reference data ────────────────────────────────────────────────────────────────────────

-- Subnet -> VLAN: netsight.vlan_subnets (IPv4) and netsight.vlan_v6_ids, both seeded by site.sql.
-- IPv6: each VLAN's /64 is the ISP's DHCPv6-PD /56 plus the router's per-interface prefix ID
-- (pfSense "IPv6 Prefix ID", track6). The /56 changes without notice (it moved twice in November 2026;
-- the first change hid every IPv6 flow as 'external' for 9 days), so only the prefix IDs are
-- configured; vlan_dict (below) learns the /56.

-- IP prefix -> ASN / country, loaded daily from iptoasn.com by the netsight-asn CronJob
-- (writes asn_prefix_stage, then EXCHANGEs it in, so lookups never see an empty table).
CREATE TABLE IF NOT EXISTS netsight.asn_prefix
(
    prefix  String,
    asn     UInt32,
    country LowCardinality(String),
    as_name String
)
ENGINE = MergeTree ORDER BY prefix;

CREATE TABLE IF NOT EXISTS netsight.asn_prefix_stage AS netsight.asn_prefix;

CREATE DICTIONARY IF NOT EXISTS netsight.asn_dict
(
    prefix  String,
    asn     UInt32,
    country String,
    as_name String
)
PRIMARY KEY prefix
SOURCE(CLICKHOUSE(DB 'netsight' TABLE 'asn_prefix'))
LAYOUT(IP_TRIE)
LIFETIME(MIN 3600 MAX 7200);

-- Defined before dns_raw: its `vlan` DEFAULT calls vlan_dict, and ClickHouse checks that the
-- dictionary exists when the table is created (a fresh install failed here before 2026-12).
-- net-hostmap snapshots from pfSense (DHCP leases, static mappings, Unbound overrides, ARP, NDP),
-- every 5 min via the forwarder (logtype netsight_hostmap -> ingest). The authoritative IP -> MAC map,
-- including rotating IPv6 privacy addresses, and the DHCP hostname when the device sent one.
CREATE TABLE IF NOT EXISTS netsight.hostmap_raw
(
    ts   DateTime('UTC'),
    ip   IPv6,
    mac  String,
    host String
)
ENGINE = ReplacingMergeTree(ts)
ORDER BY (ip, mac)
TTL ts + INTERVAL 30 DAY DELETE;

-- IP -> VLAN for dns_raw.vlan and flows_mv: the IPv4 subnets, plus every /56 that net-hostmap has seen
-- on the LAN (global unicast) with each vlan_v6_ids prefix ID. A /56 counts only once hosts show up
-- under at least two of our prefix IDs, so a stray outside neighbour can't claim one. After a PD change
-- the new /56 appears within one hostmap snapshot + LIFETIME; the old one ages out with hostmap's TTL.
CREATE OR REPLACE DICTIONARY netsight.vlan_dict
(
    prefix    String,
    vlan_id   UInt16,
    vlan_name String
)
PRIMARY KEY prefix
SOURCE(CLICKHOUSE(QUERY '
    SELECT prefix, vlan_id, vlan_name FROM netsight.vlan_subnets
    UNION ALL
    SELECT concat(substring(pd.p56, 1, 4), \':\', substring(pd.p56, 5, 4), \':\', substring(pd.p56, 9, 4), \':\',
                  substring(pd.p56, 13, 2), i.prefix_id, \'::/64\'),
           i.vlan_id, i.vlan_name
    FROM (
        SELECT p56 FROM (
            SELECT DISTINCT lower(substring(hex(ip), 1, 14)) AS p56, lower(substring(hex(ip), 15, 2)) AS pid
            FROM netsight.hostmap_raw WHERE substring(hex(ip), 1, 1) IN (\'2\', \'3\')
        ) AS seen INNER JOIN netsight.vlan_v6_ids AS v ON seen.pid = v.prefix_id
        GROUP BY p56 HAVING uniqExact(pid) >= 2
    ) AS pd CROSS JOIN netsight.vlan_v6_ids AS i'))
LAYOUT(IP_TRIE)
LIFETIME(300);

-- Private addresses that no site.toml network covers: still the home network (the router only sees them
-- because they're on one of its interfaces), so they count as local under 'unlisted <subnet>' instead of
-- vanishing as 'external' (a new VLAN missing from site.toml lost 1.5 days of its traffic that way,
-- 2026-12). IPv4 by /24 (CGNAT 100.64/10, e.g. a tailnet, as one), IPv6 ULA by /64. Loopback,
-- link-local and multicast stay unclassified: that's the router talking to itself or its link.
CREATE OR REPLACE FUNCTION netsight_unlisted AS (ip) -> multiIf(
    isIPAddressInRange(toString(ip), '::ffff:10.0.0.0/104') OR isIPAddressInRange(toString(ip), '::ffff:172.16.0.0/108')
        OR isIPAddressInRange(toString(ip), '::ffff:192.168.0.0/112'),
        concat('unlisted ', replaceOne(toString(IPv6CIDRToRange(ip, 120).1), '::ffff:', ''), '/24'),
    isIPAddressInRange(toString(ip), '::ffff:100.64.0.0/106'), 'unlisted 100.64.0.0/10',
    isIPAddressInRange(toString(ip), 'fc00::/7'), concat('unlisted ', toString(IPv6CIDRToRange(ip, 64).1), '/64'),
    '');
-- The network an address is on: its site.toml network, else its unlisted subnet, else '' (not ours).
CREATE OR REPLACE FUNCTION netsight_vlan_of AS (ip) -> multiIf(
    dictGetOrDefault('netsight.vlan_dict', 'vlan_name', tuple(ip), '') != '',
        dictGetOrDefault('netsight.vlan_dict', 'vlan_name', tuple(ip), ''),
    netsight_unlisted(ip));
-- What kind of DNS server a lookup or connection went to, for spotting devices that don't use yours:
--   'resolver'  one devices are meant to use (site.sql netsight_dns_resolver: routers, dns.resolvers)
--   'local'     another address on your networks (a device answering DNS, or asked to: lateral movement)
--   'unlisted'  a private address on no listed network (often the DNS server of a network the device
--               was on before; the router's DNS redirect, if any, answers in its place)
--   'public'    an internet resolver (8.8.8.8, 1.1.1.1, a VPN's or ISP's DNS)
--   ''          not recorded (DNS sources that log no server address store ::)
-- Link-local, loopback, multicast and broadcast count as 'local'. Classify distinct servers (after a
-- GROUP BY), not every row: it does several dictionary lookups.
CREATE OR REPLACE FUNCTION netsight_dns_server_kind AS (ip) -> multiIf(
    ip = toIPv6('::'), '',
    netsight_dns_resolver(ip), 'resolver',
    startsWith(netsight_vlan_of(ip), 'unlisted '), 'unlisted',
    netsight_vlan_of(ip) != '' OR isIPAddressInRange(toString(ip), 'fe80::/10')
        OR isIPAddressInRange(toString(ip), 'ff00::/8') OR isIPAddressInRange(toString(ip), '::ffff:224.0.0.0/100')
        OR isIPAddressInRange(toString(ip), '::ffff:169.254.0.0/112') OR isIPAddressInRange(toString(ip), '::ffff:127.0.0.0/104')
        OR ip = toIPv6('::1') OR ip = toIPv6('255.255.255.255') OR ip = toIPv6('0.0.0.0'), 'local',
    'public');

-- ── DNS ───────────────────────────────────────────────────────────────────────────────────

-- One row per DNS transaction seen by Zeek on pfSense. client_mac/client_host are stamped by the
-- log forwarder at the moment of the query (net-hostmap: DHCP + ARP + NDP), so history stays
-- attributed to the right device after an IP moves.
CREATE TABLE IF NOT EXISTS netsight.dns_raw
(
    ts          DateTime64(3, 'UTC') CODEC(Delta, ZSTD(3)),
    uid         String CODEC(ZSTD(3)),
    trans_id    UInt16,
    client_ip   IPv6,
    client_mac  LowCardinality(String),
    client_host LowCardinality(String),
    vlan        LowCardinality(String) DEFAULT netsight_vlan_of(client_ip),
    server_ip   IPv6,
    proto       LowCardinality(String),
    query       String CODEC(ZSTD(3)),
    qtype       LowCardinality(String),
    rcode       LowCardinality(String),
    answers     Array(String) CODEC(ZSTD(3)),
    rejected    Bool,
    rtt         Float32,
    sensor      LowCardinality(String)
)
ENGINE = ReplacingMergeTree
PARTITION BY toDate(ts)
ORDER BY (client_mac, ts, uid, trans_id, qtype)
TTL toDateTime(ts) + INTERVAL 45 DAY DELETE
SETTINGS ttl_only_drop_parts = 1;

-- Existing installs: unlisted private networks too (netsight_vlan_of). Changes only the default, no rewrite.
ALTER TABLE netsight.dns_raw MODIFY COLUMN vlan LowCardinality(String) DEFAULT netsight_vlan_of(client_ip);

-- MAC -> hostname, learned from rows where the forwarder knew the name (typically the IPv4 lease).
-- Lets an IPv6 privacy-address lookup from the same MAC carry the device's name too.
CREATE TABLE IF NOT EXISTS netsight.mac_names
(
    mac       String,
    host      String,
    last_seen DateTime('UTC')
)
ENGINE = ReplacingMergeTree(last_seen)
ORDER BY mac;

CREATE MATERIALIZED VIEW IF NOT EXISTS netsight.mac_names_mv TO netsight.mac_names AS
SELECT client_mac AS mac, client_host AS host, toDateTime(ts) AS last_seen
FROM netsight.dns_raw
WHERE client_mac != '' AND client_host != '';

-- Hand-set names for devices that never announce one: netsight.device_names_manual, seeded by site.sql
-- from site.toml [devices].

-- MAC -> friendly name. Precedence: hand-set > DHCP/static/Unbound (hostmap) > learned from DNS rows.
-- CREATE OR REPLACE so source changes apply on the next sync.
CREATE OR REPLACE DICTIONARY netsight.mac_name
(
    mac  String,
    host String
)
PRIMARY KEY mac
SOURCE(CLICKHOUSE(QUERY '
    SELECT mac, multiIf(manual != \'\', manual, hm != \'\', hm, dn != \'\', dn, \'\') AS host
    FROM (
        SELECT mac, max(manual) AS manual, max(hm) AS hm, max(dn) AS dn FROM (
            SELECT mac, name AS manual, \'\' AS hm, \'\' AS dn FROM netsight.device_names_manual
            UNION ALL
            SELECT mac, \'\', argMax(host, ts), \'\' FROM netsight.hostmap_raw WHERE host != \'\' GROUP BY mac
            UNION ALL
            SELECT mac, \'\', \'\', argMax(host, last_seen) FROM netsight.mac_names GROUP BY mac
        ) GROUP BY mac
    ) WHERE host != \'\''))
LAYOUT(COMPLEX_KEY_HASHED())
LIFETIME(MIN 60 MAX 120);

-- Last-seen IP -> device, learned from DNS rows. Used to stamp flows with a device at insert time.
CREATE TABLE IF NOT EXISTS netsight.ip_seen
(
    ip        IPv6,
    mac       String,
    host      String,
    vlan      LowCardinality(String),
    last_seen DateTime('UTC')
)
ENGINE = ReplacingMergeTree(last_seen)
ORDER BY ip
TTL last_seen + INTERVAL 30 DAY DELETE;

CREATE MATERIALIZED VIEW IF NOT EXISTS netsight.ip_seen_mv TO netsight.ip_seen AS
SELECT client_ip AS ip, client_mac AS mac,
       if(client_host != '', client_host, dictGetOrDefault('netsight.mac_name', 'host', tuple(client_mac), '')) AS host,
       vlan, toDateTime(ts) AS last_seen
FROM netsight.dns_raw
-- Not rows from IP-only sources (AdGuard, Pi-hole; synthetic uid 'N…'): their MAC was itself looked up
-- from ip_device at insert, and feeding it back would keep a stale IP -> MAC mapping alive after DHCP
-- moves the address. (Installs older than 2026-12 have the view without this line; they have no such rows.)
WHERE client_mac != '' AND NOT startsWith(uid, 'N');

-- IP -> device (MAC + friendly name), from the hostmap (last day) plus IPs seen in DNS. Stamps flows
-- at insert time.
CREATE OR REPLACE DICTIONARY netsight.ip_device
(
    ip   IPv6,
    mac  String,
    host String
)
PRIMARY KEY ip
SOURCE(CLICKHOUSE(QUERY '
    SELECT ip, argMax(m, ts) AS mac,
           dictGetOrDefault(\'netsight.mac_name\', \'host\', tuple(argMax(m, ts)), \'\') AS host
    FROM (
        SELECT ip, mac AS m, ts FROM netsight.hostmap_raw WHERE ts > now() - INTERVAL 1 DAY AND mac != \'\'
        UNION ALL
        SELECT ip, mac AS m, last_seen AS ts FROM netsight.ip_seen WHERE mac != \'\'
    ) GROUP BY ip'))
LAYOUT(COMPLEX_KEY_HASHED())
LIFETIME(MIN 60 MAX 120);

-- Daily per-device per-domain rollup (kept ~13 months). `domain` is the registrable domain.
CREATE TABLE IF NOT EXISTS netsight.dns_1d
(
    day      Date,
    mac      String,
    host     SimpleAggregateFunction(anyLast, String),
    vlan     LowCardinality(String),
    domain   String,
    queries  UInt64,
    blocked  UInt64,
    nxdomain UInt64
)
ENGINE = SummingMergeTree
PARTITION BY toYYYYMM(day)
ORDER BY (mac, day, vlan, domain)
TTL day + INTERVAL 400 DAY DELETE;

-- An install whose dns_1d_mv predates site.toml (2026-12) still has its sinkhole address written into
-- the view, so changing dns.sinkhole_answers there also needs this view recreated (ask first: live data).
CREATE MATERIALIZED VIEW IF NOT EXISTS netsight.dns_1d_mv TO netsight.dns_1d AS
SELECT
    toDate(ts) AS day,
    client_mac AS mac,
    if(client_host != '', client_host, dictGetOrDefault('netsight.mac_name', 'host', tuple(client_mac), '')) AS host,
    vlan,
    if(cutToFirstSignificantSubdomain(query) = '', query, cutToFirstSignificantSubdomain(query)) AS domain,
    count() AS queries,
    countIf(netsight_dns_blocked(answers)) AS blocked,
    countIf(rcode = 'NXDOMAIN') AS nxdomain
FROM netsight.dns_raw
GROUP BY day, mac, host, vlan, domain;

-- ── Flows ─────────────────────────────────────────────────────────────────────────────────

-- Landing table for goflow2 (pfSense pflow/IPFIX). Null engine: rows only feed flows_mv.
CREATE TABLE IF NOT EXISTS netsight.flows_in
(
    ts            DateTime64(3, 'UTC'),
    ts_end        DateTime64(3, 'UTC'),
    src_ip        IPv6,
    dst_ip        IPv6,
    src_port      UInt16,
    dst_port      UInt16,
    proto         LowCardinality(String),
    bytes         UInt64,
    packets       UInt64,
    in_if         UInt32,
    out_if        UInt32,
    sampler       IPv6
)
ENGINE = Null;

-- One row per pf state per direction. pflow exports each state twice (A->B and B->A), so for a
-- device: bytes where it is src = upload, bytes where it is dst = download.
CREATE TABLE IF NOT EXISTS netsight.flows_raw
(
    ts             DateTime64(3, 'UTC') CODEC(Delta, ZSTD(3)),
    ts_end         DateTime64(3, 'UTC') CODEC(Delta, ZSTD(3)),
    src_ip         IPv6,
    dst_ip         IPv6,
    src_port       UInt16,
    dst_port       UInt16,
    proto          LowCardinality(String),
    bytes          UInt64,
    packets        UInt64,
    in_if          UInt32,
    out_if         UInt32,
    sampler        IPv6,
    src_vlan       LowCardinality(String),
    dst_vlan       LowCardinality(String),
    src_mac        LowCardinality(String),
    src_host       LowCardinality(String),
    dst_mac        LowCardinality(String),
    dst_host       LowCardinality(String),
    direction      LowCardinality(String),  -- out | in | internal | external
    remote_ip      IPv6,
    remote_asn     UInt32,
    remote_as_name LowCardinality(String),
    remote_country LowCardinality(String),
    remote_name    String CODEC(ZSTD(3))      -- hostname the device looked up for remote_ip ('' = unknown)
)
ENGINE = MergeTree
PARTITION BY toDate(ts)
ORDER BY (direction, ts)
TTL toDateTime(ts) + INTERVAL 45 DAY DELETE
SETTINGS ttl_only_drop_parts = 1;

ALTER TABLE netsight.flows_raw ADD INDEX IF NOT EXISTS idx_src_mac src_mac TYPE set(0) GRANULARITY 4;
ALTER TABLE netsight.flows_raw ADD INDEX IF NOT EXISTS idx_dst_mac dst_mac TYPE set(0) GRANULARITY 4;
ALTER TABLE netsight.flows_raw ADD INDEX IF NOT EXISTS idx_remote remote_ip TYPE bloom_filter GRANULARITY 4;
-- v2 (flow map): name the remote side. Added in place on existing installs.
ALTER TABLE netsight.flows_raw ADD COLUMN IF NOT EXISTS remote_name String CODEC(ZSTD(3));

-- DNS answer IP -> the hostname that resolved to it, so a flow can say "drive.google.com" instead of
-- "AS15169". Per device first (the name *this* device looked up — CDN IPs serve many names), then any
-- device. 24h window; flow2ch delays inserts ~150s so the matching lookup has landed by then.
CREATE DICTIONARY IF NOT EXISTS netsight.answer_by_client
(
    mac  String,
    ip   IPv6,
    name String
)
PRIMARY KEY mac, ip
SOURCE(CLICKHOUSE(QUERY '
    SELECT client_mac AS mac, toIPv6(a) AS ip, argMax(query, ts) AS name
    FROM netsight.dns_raw ARRAY JOIN answers AS a
    WHERE ts > now() - INTERVAL 24 HOUR AND client_mac != \'\' AND (isIPv4String(a) OR isIPv6String(a))
    GROUP BY mac, ip'))
LAYOUT(COMPLEX_KEY_HASHED())
LIFETIME(MIN 30 MAX 60);

CREATE DICTIONARY IF NOT EXISTS netsight.answer_by_ip
(
    ip   IPv6,
    name String
)
PRIMARY KEY ip
SOURCE(CLICKHOUSE(QUERY '
    SELECT toIPv6(a) AS ip, argMax(query, ts) AS name
    FROM netsight.dns_raw ARRAY JOIN answers AS a
    WHERE ts > now() - INTERVAL 24 HOUR AND (isIPv4String(a) OR isIPv6String(a))
    GROUP BY ip'))
LAYOUT(COMPLEX_KEY_HASHED())
LIFETIME(MIN 30 MAX 60);

-- v4 = v3 + unlisted private networks count as local (netsight_vlan_of).
-- v3 = v2 (remote_name) + drop pflow's interface-0 records. pfSense exports each internet connection
-- twice: from the LAN/VLAN-side state (in_if/out_if = that interface) and from the WAN-side NAT state
-- (in_if = out_if = 0, but with the same pre-NAT internal addresses and identical byte counts). Keeping
-- both doubled every device's internet totals (verified 2026-11-11: 16,747 of 23,663 connections in
-- an hour appeared in both, 665 MiB each side). Create the new view before dropping the old ones: a
-- batch landing in between is counted twice rather than lost.
CREATE MATERIALIZED VIEW IF NOT EXISTS netsight.flows_mv_v4 TO netsight.flows_raw AS
SELECT
    ts, ts_end, src_ip, dst_ip, src_port, dst_port, proto, bytes, packets, in_if, out_if, sampler,
    netsight_vlan_of(src_ip) AS src_vlan,
    netsight_vlan_of(dst_ip) AS dst_vlan,
    -- Local side with no DNS-learned MAC (e.g. a NAS that never queries): identify it by IP as
    -- 'ip:<addr>' so it still gets its own device row instead of pooling into ''.
    if(src_vlan = '', '', if(dictGetOrDefault('netsight.ip_device', 'mac', tuple(src_ip), '') = '',
        concat('ip:', replaceOne(toString(src_ip), '::ffff:', '')),
        dictGetOrDefault('netsight.ip_device', 'mac', tuple(src_ip), ''))) AS src_mac,
    dictGetOrDefault('netsight.ip_device', 'host', tuple(src_ip), '') AS src_host,
    if(dst_vlan = '', '', if(dictGetOrDefault('netsight.ip_device', 'mac', tuple(dst_ip), '') = '',
        concat('ip:', replaceOne(toString(dst_ip), '::ffff:', '')),
        dictGetOrDefault('netsight.ip_device', 'mac', tuple(dst_ip), ''))) AS dst_mac,
    dictGetOrDefault('netsight.ip_device', 'host', tuple(dst_ip), '') AS dst_host,
    multiIf(src_vlan != '' AND dst_vlan != '', 'internal',
            src_vlan != '', 'out',
            dst_vlan != '', 'in',
            'external') AS direction,
    if(direction = 'in', src_ip, dst_ip) AS remote_ip,
    dictGetOrDefault('netsight.asn_dict', 'asn',     tuple(remote_ip), toUInt32(0)) AS remote_asn,
    dictGetOrDefault('netsight.asn_dict', 'as_name', tuple(remote_ip), '') AS remote_as_name,
    dictGetOrDefault('netsight.asn_dict', 'country', tuple(remote_ip), '') AS remote_country,
    if(direction IN ('in', 'out'),
       dictGetOrDefault('netsight.answer_by_client', 'name', (if(direction = 'in', dst_mac, src_mac), remote_ip),
           dictGetOrDefault('netsight.answer_by_ip', 'name', tuple(remote_ip), '')),
       '') AS remote_name
FROM netsight.flows_in
WHERE NOT (in_if = 0 AND out_if = 0);

DROP VIEW IF EXISTS netsight.flows_mv;
DROP VIEW IF EXISTS netsight.flows_mv_v2;
DROP VIEW IF EXISTS netsight.flows_mv_v3;

-- Hourly per-device rollup (kept ~13 months). Each flow is counted once for each local side.
CREATE TABLE IF NOT EXISTS netsight.flows_1h
(
    hour           DateTime('UTC'),
    vlan           LowCardinality(String),
    mac            String,
    host           SimpleAggregateFunction(anyLast, String),
    remote_asn     UInt32,
    remote_as_name SimpleAggregateFunction(anyLast, String),
    remote_country LowCardinality(String),
    bytes_up       UInt64,
    bytes_down     UInt64,
    pkts_up        UInt64,
    pkts_down      UInt64,
    flows          UInt64
)
ENGINE = SummingMergeTree
PARTITION BY toYYYYMM(hour)
ORDER BY (hour, vlan, mac, remote_asn, remote_country)
TTL hour + INTERVAL 400 DAY DELETE;

CREATE MATERIALIZED VIEW IF NOT EXISTS netsight.flows_1h_mv TO netsight.flows_1h AS
SELECT
    toStartOfHour(ts) AS hour,
    side.3 AS vlan,
    side.1 AS mac,
    side.2 AS host,
    remote_asn,
    remote_as_name,
    remote_country,
    if(side.4, bytes, 0)   AS bytes_up,
    if(side.4, 0, bytes)   AS bytes_down,
    if(side.4, packets, 0) AS pkts_up,
    if(side.4, 0, packets) AS pkts_down,
    1 AS flows
FROM netsight.flows_raw
ARRAY JOIN [(src_mac, src_host, src_vlan, true), (dst_mac, dst_host, dst_vlan, false)] AS side
WHERE side.3 != '' AND direction != 'external';

-- Daily per-device totals, kept forever (tiny).
CREATE TABLE IF NOT EXISTS netsight.device_1d
(
    day        Date,
    vlan       LowCardinality(String),
    mac        String,
    host       SimpleAggregateFunction(anyLast, String),
    bytes_up   UInt64,
    bytes_down UInt64,
    flows      UInt64
)
ENGINE = SummingMergeTree
ORDER BY (day, vlan, mac);

CREATE MATERIALIZED VIEW IF NOT EXISTS netsight.device_1d_mv TO netsight.device_1d AS
SELECT toDate(hour) AS day, vlan, mac, host, bytes_up, bytes_down, flows
FROM netsight.flows_1h;

-- ── Snort OpenAppID (optional) ────────────────────────────────────────────────────────────────
-- Which application a connection was, as Snort 2's OpenAppID identified it on the router. Fed by ingest
-- (parser snort_appid) from lines a converter on the router writes from Snort's unified2 AppID alerts:
-- one row per connection 5-tuple, app and minute, with how many alerting packets it covered. Join to
-- flows_raw on the 5-tuple (either orientation) and time.
CREATE TABLE IF NOT EXISTS netsight.appid_raw
(
    ts        DateTime64(3, 'UTC') CODEC(Delta, ZSTD(3)),
    src_ip    IPv6,
    dst_ip    IPv6,
    src_port  UInt16,
    dst_port  UInt16,
    proto     LowCardinality(String),
    app       LowCardinality(String),
    events    UInt32,
    sensor    LowCardinality(String)
)
ENGINE = ReplacingMergeTree
PARTITION BY toDate(ts)
ORDER BY (sensor, ts, src_ip, dst_ip, src_port, dst_port, proto, app)
TTL toDateTime(ts) + INTERVAL 45 DAY DELETE
SETTINGS ttl_only_drop_parts = 1;

-- OpenAppID's own per-app totals for each stats period (5 min by default; parser snort_appstats, from
-- u2openappid's output). Whole-sensor totals: Snort 2 doesn't break them down by client. Snort writes
-- several records for one app in one period, so query with sum(); `rec` (a hash of the source line)
-- keeps them apart while a re-read of the same line collapses, but only once ClickHouse merges: read
-- with FINAL (or GROUP BY ts, app, rec first) so a recent re-read isn't summed twice. Same for
-- appid_raw's `events`.
CREATE TABLE IF NOT EXISTS netsight.appid_stats
(
    ts        DateTime('UTC'),
    app       LowCardinality(String),
    tx_bytes  UInt64,
    rx_bytes  UInt64,
    rec       String,
    sensor    LowCardinality(String)
)
ENGINE = ReplacingMergeTree
PARTITION BY toYYYYMM(ts)
ORDER BY (sensor, ts, app, rec)
TTL ts + INTERVAL 400 DAY DELETE;

-- A connection's endpoints in a fixed order, so a record and its reply (and Snort's view of either)
-- give the same key: proto|lower ip#port|higher ip#port, IPv4 without the ::ffff: prefix.
CREATE OR REPLACE FUNCTION netsight_conn_key AS (proto, ip1, port1, ip2, port2) -> concat(upper(proto), '|',
    least(concat(replaceOne(toString(ip1), '::ffff:', ''), '#', toString(port1)),
          concat(replaceOne(toString(ip2), '::ffff:', ''), '#', toString(port2))), '|',
    greatest(concat(replaceOne(toString(ip1), '::ffff:', ''), '#', toString(port1)),
             concat(replaceOne(toString(ip2), '::ffff:', ''), '#', toString(port2))));

-- Snort OpenAppID's app per connection (appid_raw, above; optional), for conn.app. One name per
-- connection: OpenAppID often reports a protocol (HTTPS, SSH) and an application (GitHub, OpenSSH) for
-- the same one, so the non-generic name with the most events (summed over the connection) wins and the
-- protocol is the fallback. The last 2 days only, to keep the dictionary small: older connections show
-- no app. FINAL so a re-read line that hasn't merged yet doesn't count its events twice.
CREATE OR REPLACE DICTIONARY netsight.appid_conn
(
    key String,
    app String
)
PRIMARY KEY key
SOURCE(CLICKHOUSE(QUERY '
    SELECT key, argMax(app, (app NOT IN (\'HTTPS\', \'HTTP\', \'SSL\', \'SSL client\', \'TLS\', \'SSH\', \'DNS\', \'QUIC\', \'TCP\', \'UDP\'), ev)) AS app
    FROM (SELECT netsight_conn_key(proto, src_ip, src_port, dst_ip, dst_port) AS key, app, sum(events) AS ev
          FROM netsight.appid_raw FINAL WHERE ts > now() - INTERVAL 2 DAY GROUP BY key, app)
    GROUP BY key'))
LAYOUT(COMPLEX_KEY_HASHED())
LIFETIME(MIN 60 MAX 120);

-- ── TLS / SSH crypto (optional; Zeek ssl.log, ssh.log, x509.log) ─────────────────────────────────
-- What each connection's handshake negotiated, for spotting devices and services on old crypto. Fed by
-- ingest (parsers zeek_ssl, zeek_ssh, zeek_x509) from a Zeek that runs its TLS/SSH analyzers. Passive:
-- it shows what was used, not everything a server would accept. TLS 1.3 encrypts the certificate, so
-- x509_raw only has certificates from TLS 1.2 and older handshakes.

-- One row per TLS/DTLS connection. client_* is Zeek's originator; server_vlan is set for servers on your
-- networks. version/cipher/curve are '' when Zeek saw no server reply (history 'C', not established).
CREATE TABLE IF NOT EXISTS netsight.tls_raw
(
    ts            DateTime64(3, 'UTC') CODEC(Delta, ZSTD(3)),
    uid           String CODEC(ZSTD(3)),
    client_ip     IPv6,
    client_mac    LowCardinality(String),
    client_host   LowCardinality(String),
    vlan          LowCardinality(String) DEFAULT netsight_vlan_of(client_ip),
    server_ip     IPv6,
    server_port   UInt16,
    server_vlan   LowCardinality(String) DEFAULT netsight_vlan_of(server_ip),
    server_name   String CODEC(ZSTD(3)),
    version       LowCardinality(String),
    cipher        LowCardinality(String),
    curve         LowCardinality(String),
    next_protocol LowCardinality(String),
    resumed       Bool,
    established   Bool,
    history       LowCardinality(String),
    cert_fp       String CODEC(ZSTD(3)),
    ja3           String CODEC(ZSTD(3)),
    ja4           String CODEC(ZSTD(3)),
    ja3s          String CODEC(ZSTD(3)),
    transport     LowCardinality(String),
    sensor        LowCardinality(String)
)
ENGINE = ReplacingMergeTree
PARTITION BY toDate(ts)
ORDER BY (client_mac, ts, uid)
TTL toDateTime(ts) + INTERVAL 45 DAY DELETE
SETTINGS ttl_only_drop_parts = 1;

-- One row per SSH connection: negotiated algorithms and both sides' software. Few rows, so kept 13 months.
-- auth_success: 1 / 0, or -1 when Zeek couldn't tell.
CREATE TABLE IF NOT EXISTS netsight.ssh_raw
(
    ts              DateTime64(3, 'UTC') CODEC(Delta, ZSTD(3)),
    uid             String CODEC(ZSTD(3)),
    client_ip       IPv6,
    client_mac      LowCardinality(String),
    client_host     LowCardinality(String),
    vlan            LowCardinality(String) DEFAULT netsight_vlan_of(client_ip),
    server_ip       IPv6,
    server_port     UInt16,
    server_vlan     LowCardinality(String) DEFAULT netsight_vlan_of(server_ip),
    version         UInt8,
    client          String CODEC(ZSTD(3)),
    server          String CODEC(ZSTD(3)),
    kex_alg         LowCardinality(String),
    cipher_alg      LowCardinality(String),
    mac_alg         LowCardinality(String),
    host_key_alg    LowCardinality(String),
    compression_alg LowCardinality(String),
    auth_success    Int8,
    direction       LowCardinality(String),
    sensor          LowCardinality(String)
)
ENGINE = ReplacingMergeTree
PARTITION BY toYYYYMM(ts)
ORDER BY (client_mac, ts, uid)
TTL toDateTime(ts) + INTERVAL 400 DAY DELETE;

-- Certificates seen in TLS 1.2-and-older handshakes, one row per fingerprint (tls_raw.cert_fp = the
-- server's leaf). Read with FINAL or argMax(..., ts): Zeek logs a certificate again each time it re-sees it.
CREATE TABLE IF NOT EXISTS netsight.x509_raw
(
    ts          DateTime64(3, 'UTC'),
    fingerprint String,
    subject     String CODEC(ZSTD(3)),
    issuer      String CODEC(ZSTD(3)),
    key_alg     LowCardinality(String),
    key_type    LowCardinality(String),
    key_length  UInt32,
    sig_alg     LowCardinality(String),
    curve       LowCardinality(String),
    not_before  DateTime('UTC'),
    not_after   DateTime('UTC'),
    san_dns     Array(String) CODEC(ZSTD(3)),
    is_ca       Bool,
    host_cert   Bool,
    sensor      LowCardinality(String)
)
ENGINE = ReplacingMergeTree(ts)
ORDER BY fingerprint
TTL toDateTime(ts) + INTERVAL 400 DAY DELETE;

-- 'tcp' for TLS, 'udp' for QUIC and DTLS ('' when the sensor doesn't log it; a small Zeek script adds it to
-- ssl.log, README "Other protocols"). Added in place on existing installs.
ALTER TABLE netsight.tls_raw ADD COLUMN IF NOT EXISTS transport LowCardinality(String) AFTER ja3s;

-- Other protocols with crypto worth grading, one row per connection (parsers zeek_smb, zeek_kerberos,
-- zeek_ntlm, zeek_rdp, zeek_snmp): protocol 'smb' | 'kerberos' | 'ntlm' | 'rdp' | 'snmp'.
--   smb       version = dialect (SMB1, 2.0.2, 2.1, 3.0, 3.0.2, 3.1.1, '2+' = negotiation not seen),
--             algo = 'encrypted' | 'plaintext', detail = 'signed' | 'unsigned'
--   kerberos  version = request type (AS, TGS), algo = ticket cipher (aes256-cts-hmac-sha1-96, rc4-hmac, ...)
--   ntlm      that NTLM was used (ok = succeeded)
--   rdp       version = security protocol (RDP = no TLS; SSL, HYBRID = CredSSP), algo/detail = encryption
--   snmp      version = '1' | '2c' | '3'
-- No user names, host names, cookies or community strings are stored. Few rows: kept 13 months.
CREATE TABLE IF NOT EXISTS netsight.proto_crypto_raw
(
    ts          DateTime64(3, 'UTC') CODEC(Delta, ZSTD(3)),
    uid         String CODEC(ZSTD(3)),
    client_ip   IPv6,
    client_mac  LowCardinality(String),
    client_host LowCardinality(String),
    vlan        LowCardinality(String) DEFAULT netsight_vlan_of(client_ip),
    server_ip   IPv6,
    server_port UInt16,
    server_vlan LowCardinality(String) DEFAULT netsight_vlan_of(server_ip),
    protocol    LowCardinality(String),
    version     LowCardinality(String),
    algo        LowCardinality(String),
    detail      LowCardinality(String),
    ok          Int8,
    sensor      LowCardinality(String)
)
ENGINE = ReplacingMergeTree
PARTITION BY toYYYYMM(ts)
ORDER BY (protocol, client_mac, ts, uid)
TTL toDateTime(ts) + INTERVAL 400 DAY DELETE;

-- Grading. Standards, not per-site tuning: SSL and NULL/EXPORT/anonymous/RC4/DES/3DES/MD5 suites are
-- broken; TLS 1.0/1.1 (RFC 8996), RSA or static DH key exchange (no forward secrecy) and small curves are weak; CBC
-- suites under TLS 1.2 are legacy (still safe in practice, but not what a current stack picks).
-- One function per check, so the grading below, the Crypto scorecards and your own queries agree.
CREATE OR REPLACE FUNCTION netsight_tls_broken_cipher AS (cipher) -> match(cipher, '(?i)NULL|EXPORT|_anon_|RC4|DES_|IDEA|MD5');
-- RSA key transport, or static (EC)DH: the session secret depends only on the server's long-term key.
CREATE OR REPLACE FUNCTION netsight_tls_no_fs AS (cipher) -> match(cipher, '^TLS_(RSA|DH|ECDH)_');
CREATE OR REPLACE FUNCTION netsight_tls_cbc AS (cipher) -> position(cipher, '_CBC_') > 0;
CREATE OR REPLACE FUNCTION netsight_tls_small_curve AS (curve) -> curve IN ('secp160r1', 'secp160r2', 'secp192r1',
    'secp224r1', 'sect163k1', 'sect163r1', 'sect163r2', 'sect193r1', 'sect193r2', 'sect233k1', 'sect233r1');
CREATE OR REPLACE FUNCTION netsight_tls_issue AS (version, cipher, curve) -> multiIf(
    cipher = '', '',
    version IN ('SSLv2', 'SSLv3'), 'SSL 2/3',
    netsight_tls_broken_cipher(cipher), 'broken cipher suite',
    version IN ('TLSv10', 'TLSv11', 'DTLSv10'), 'TLS 1.0/1.1',
    netsight_tls_no_fs(cipher), 'no forward secrecy (RSA or static DH key exchange)',
    netsight_tls_small_curve(curve), 'small curve',
    netsight_tls_cbc(cipher), 'CBC cipher suite',
    '');
-- 'broken' | 'weak' | 'legacy' | 'ok', or 'unknown' when no server reply (no cipher) was seen.
CREATE OR REPLACE FUNCTION netsight_tls_risk AS (version, cipher, curve) -> multiIf(
    cipher = '', 'unknown',
    netsight_tls_issue(version, cipher, curve) IN ('SSL 2/3', 'broken cipher suite'), 'broken',
    netsight_tls_issue(version, cipher, curve) = 'CBC cipher suite', 'legacy',
    netsight_tls_issue(version, cipher, curve) != '', 'weak',
    'ok');
-- Post-quantum hybrid key exchange (X25519MLKEM768, the older X25519Kyber768Draft00, ...). A Zeek that
-- doesn't know a group's name logs its code point: 4587-4589 are the ML-KEM hybrids, 25497 X25519Kyber768.
CREATE OR REPLACE FUNCTION netsight_tls_pq AS (curve) -> match(curve, '(?i)mlkem|kyber|^unknown-(4587|4588|4589|25497)$');
-- What the key exchange was, as a label. Zeek logs a group (curve) only for (EC)DHE in a full handshake, so
-- without one the suite says it: TLS_RSA_* = RSA key transport (the client encrypts the secret to the
-- certificate's key: no forward secrecy), TLS_DHE_* = finite-field DHE (Zeek doesn't log its size),
-- TLS_DH_* / TLS_ECDH_* = static (no forward secrecy), *_anon_* = unauthenticated (broken). A resumed session reuses an earlier handshake's keys.
CREATE OR REPLACE FUNCTION netsight_tls_kx AS (cipher, curve, resumed) -> multiIf(
    curve != '', curve,
    cipher = '', '',
    position(cipher, '_anon_') > 0, 'anonymous DH',
    startsWith(cipher, 'TLS_RSA_'), 'RSA key transport',
    startsWith(cipher, 'TLS_DHE_'), 'DHE (finite field)',
    startsWith(cipher, 'TLS_DH_') OR startsWith(cipher, 'TLS_ECDH_'), 'static DH',
    resumed, 'resumed session',
    'not logged');
-- 'broken' | 'weak' | 'ok' | 'unknown' for the key exchange alone, and why. Quantum exposure is graded separately
-- (netsight_tls_pq): every classical key exchange here is quantum-vulnerable.
CREATE OR REPLACE FUNCTION netsight_tls_kx_issue AS (cipher, curve, resumed) -> multiIf(
    cipher = '', '',
    position(cipher, '_anon_') > 0, 'no authentication',
    netsight_tls_no_fs(cipher), 'no forward secrecy',
    netsight_tls_small_curve(curve), 'small curve',
    netsight_tls_kx(cipher, curve, resumed) = 'DHE (finite field)', 'DHE group size not logged',
    netsight_tls_kx(cipher, curve, resumed) = 'resumed session', 'keys from an earlier full handshake',
    netsight_tls_kx(cipher, curve, resumed) = 'not logged', 'key exchange not logged',
    '');
CREATE OR REPLACE FUNCTION netsight_tls_kx_risk AS (cipher, curve, resumed) -> multiIf(
    cipher = '', 'unknown',
    netsight_tls_kx_issue(cipher, curve, resumed) = 'no authentication', 'broken',
    netsight_tls_kx_issue(cipher, curve, resumed) IN ('no forward secrecy', 'small curve'), 'weak',
    netsight_tls_kx_issue(cipher, curve, resumed) IN ('DHE group size not logged', 'key exchange not logged'), 'unknown',
    'ok');

-- SSH: SSH-1 and arcfour/DES/3DES/blowfish/CAST/none ciphers are broken; SHA-1 key exchange
-- (diffie-hellman-group*-sha1), SHA-1 host-key signatures (ssh-rsa, ssh-dss) and MD5/SHA-1/96-bit MACs
-- (with a non-AEAD cipher) are weak; CBC ciphers are legacy. A failed negotiation is reported as such:
-- often an old client the server no longer accepts, or the reverse.
CREATE OR REPLACE FUNCTION netsight_ssh_failed AS (kex, hostkey) -> hostkey = 'Algorithm negotiation failed' OR kex = 'Algorithm negotiation failed';
CREATE OR REPLACE FUNCTION netsight_ssh_broken_cipher AS (cipher) -> match(cipher, '(?i)arcfour|des|blowfish|cast128|^none$');
CREATE OR REPLACE FUNCTION netsight_ssh_sha1_kex AS (kex) -> match(kex, '(?i)sha1$|group1-');
CREATE OR REPLACE FUNCTION netsight_ssh_sha1_hostkey AS (hostkey) -> hostkey IN ('ssh-rsa', 'ssh-dss')
    OR startsWith(hostkey, 'ssh-rsa-cert') OR startsWith(hostkey, 'ssh-dss-cert');
CREATE OR REPLACE FUNCTION netsight_ssh_weak_mac AS (mac, cipher) -> match(mac, '(?i)md5|sha1|-96') AND NOT match(cipher, '(?i)gcm|poly1305');
CREATE OR REPLACE FUNCTION netsight_ssh_cbc AS (cipher) -> match(cipher, '(?i)-cbc');
CREATE OR REPLACE FUNCTION netsight_ssh_issue AS (version, kex, cipher, mac, hostkey) -> multiIf(
    version = 1, 'SSH-1',
    netsight_ssh_failed(kex, hostkey), 'negotiation failed',
    kex = '' AND cipher = '', '',
    netsight_ssh_broken_cipher(cipher), 'broken cipher',
    netsight_ssh_sha1_kex(kex), 'SHA-1 key exchange',
    netsight_ssh_sha1_hostkey(hostkey), 'SHA-1 host key signature',
    netsight_ssh_weak_mac(mac, cipher), 'SHA-1/MD5 MAC',
    netsight_ssh_cbc(cipher), 'CBC cipher',
    '');
CREATE OR REPLACE FUNCTION netsight_ssh_risk AS (version, kex, cipher, mac, hostkey) -> multiIf(
    netsight_ssh_issue(version, kex, cipher, mac, hostkey) = 'negotiation failed', 'failed',
    version != 1 AND kex = '' AND cipher = '', 'unknown',
    netsight_ssh_issue(version, kex, cipher, mac, hostkey) IN ('SSH-1', 'broken cipher'), 'broken',
    netsight_ssh_issue(version, kex, cipher, mac, hostkey) = 'CBC cipher', 'legacy',
    netsight_ssh_issue(version, kex, cipher, mac, hostkey) != '', 'weak',
    'ok');
CREATE OR REPLACE FUNCTION netsight_ssh_pq AS (kex) -> match(kex, '(?i)mlkem|sntrup');

-- Certificates: MD5/MD2 signatures, RSA under 2048 bits, DSA and EC under 256 bits are weak, as is a
-- SHA-1 signature on a non-CA certificate (a root's self-signature is never checked). Being expired at `at`
-- (when it was used) is reported first.
CREATE OR REPLACE FUNCTION netsight_cert_issue AS (key_type, key_length, sig_alg, is_ca, not_after, at) -> multiIf(
    not_after < at, 'expired',
    match(sig_alg, '(?i)md5|md2'), 'MD5 signature',
    key_type = 'rsa' AND key_length < 2048, 'RSA key under 2048 bits',
    key_type = 'dsa', 'DSA key',
    key_type = 'ecdsa' AND key_length < 256, 'EC key under 256 bits',
    NOT is_ca AND match(sig_alg, '(?i)sha1'), 'SHA-1 signature',
    '');

-- Daily TLS rollup (13 months), so "who still used TLS 1.0 in March" outlives the 45 days of tls_raw.
-- server = the SNI name, else the server address.
CREATE TABLE IF NOT EXISTS netsight.tls_1d
(
    day         Date,
    vlan        LowCardinality(String),
    mac         String,
    host        SimpleAggregateFunction(anyLast, String),
    server      String,
    server_vlan LowCardinality(String),
    version     LowCardinality(String),
    cipher      LowCardinality(String),
    curve       LowCardinality(String),
    conns       UInt64,
    established UInt64
)
ENGINE = SummingMergeTree
PARTITION BY toYYYYMM(day)
ORDER BY (day, vlan, mac, server, server_vlan, version, cipher, curve)
TTL day + INTERVAL 400 DAY DELETE;

CREATE MATERIALIZED VIEW IF NOT EXISTS netsight.tls_1d_mv TO netsight.tls_1d AS
SELECT
    toDate(ts) AS day, vlan, client_mac AS mac,
    if(client_host != '', client_host, dictGetOrDefault('netsight.mac_name', 'host', tuple(client_mac), '')) AS host,
    if(server_name != '', server_name, replaceOne(toString(server_ip), '::ffff:', '')) AS server,
    server_vlan, version, cipher, curve,
    count() AS conns, countIf(established) AS established
FROM netsight.tls_raw
GROUP BY day, vlan, mac, host, server, server_vlan, version, cipher, curve;

-- ── Investigator (manifests/netsight/investigator) ───────────────────────────────────────────
-- One row per flow record, normalised to "local device <-> remote" so every investigation query
-- sees the same columns. Internet records (in/out) put the home device on the local side; internal
-- (inter-VLAN) records put the sender on the local side and the receiving device as the remote
-- (rdevice = its MAC, rname = its friendly name). Names come from the live dictionaries; an address listed
-- in site.toml [addresses] (a local side with no MAC, 'ip:<addr>') is named from there.
CREATE OR REPLACE VIEW netsight.conn AS
SELECT
    ts, ts_end, direction,
    if(direction = 'in', dst_mac, src_mac) AS mac,
    if(netsight_address_name(if(direction = 'in', dst_mac, src_mac)) != '', netsight_address_name(if(direction = 'in', dst_mac, src_mac)),
    netsight_short_host(dictGetOrDefault('netsight.mac_name', 'host', tuple(if(direction = 'in', dst_mac, src_mac)),
        if(if(direction = 'in', dst_host, src_host) != '', if(direction = 'in', dst_host, src_host), if(direction = 'in', dst_mac, src_mac))))) AS device,
    if(direction = 'in', dst_vlan, src_vlan) AS vlan,
    replaceOne(toString(if(direction = 'in', dst_ip, src_ip)), '::ffff:', '') AS local_ip,
    if(direction = 'in', dst_port, src_port) AS local_port,
    replaceOne(toString(remote_ip), '::ffff:', '') AS rip,
    if(direction = 'in', src_port, dst_port) AS rport,
    if(remote_name != '', remote_name, dictGetOrDefault('netsight.answer_by_ip', 'name', tuple(remote_ip), '')) AS rname,
    if(rname = '', '', if(cutToFirstSignificantSubdomain(rname) != '', cutToFirstSignificantSubdomain(rname), rname)) AS domain,
    remote_asn AS asn,
    remote_as_name AS org,
    remote_country AS cc,
    proto,
    if(direction = 'in', bytes, 0) AS down,
    if(direction = 'out', bytes, 0) AS up,
    packets,
    '' AS rdevice,
    dictGetOrDefault('netsight.appid_conn', 'app', tuple(netsight_conn_key(proto, src_ip, src_port, dst_ip, dst_port)), '') AS app
FROM netsight.flows_raw
WHERE direction IN ('in', 'out')
UNION ALL
SELECT
    ts, ts_end, direction,
    src_mac AS mac,
    if(netsight_address_name(src_mac) != '', netsight_address_name(src_mac),
    netsight_short_host(dictGetOrDefault('netsight.mac_name', 'host', tuple(src_mac), if(src_host != '', src_host, src_mac)))) AS device,
    src_vlan AS vlan,
    replaceOne(toString(src_ip), '::ffff:', '') AS local_ip,
    src_port AS local_port,
    replaceOne(toString(dst_ip), '::ffff:', '') AS rip,
    dst_port AS rport,
    netsight_device_label(dst_mac, dst_host) AS rname,
    concat('home/', dst_vlan) AS domain,
    toUInt32(0) AS asn,
    'home network' AS org,
    '' AS cc,
    proto,
    toUInt64(0) AS down,
    bytes AS up,
    packets,
    dst_mac AS rdevice,
    dictGetOrDefault('netsight.appid_conn', 'app', tuple(netsight_conn_key(proto, src_ip, src_port, dst_ip, dst_port)), '') AS app
FROM netsight.flows_raw
WHERE direction = 'internal';

-- ── Threat intel (cytr.io) ───────────────────────────────────────────────────────────────────
-- intel-sync (CronJob) checks every remote IPv4 and DNS name Netsight sees against the public cytr.io
-- API (POST /v1/bulk, then /v1/{ip,domain}/X for detail on listed ones) and caches the verdicts here.
-- Each indicator is re-checked after 24h, i.e. against each new daily cytr snapshot.
CREATE TABLE IF NOT EXISTS netsight.intel
(
    indicator      String,
    kind           LowCardinality(String),   -- ip | domain
    listed         Bool,
    verdict        LowCardinality(String),   -- clean | suspicious | malicious | ... (cytr's scoring)
    reputation     UInt8,                    -- 0-100
    feed_count     UInt8,
    categories     Array(String),
    feeds          Array(String),            -- feed slugs
    max_confidence UInt8,
    snapshot       String,
    checked        DateTime('UTC')
)
ENGINE = ReplacingMergeTree(checked)
ORDER BY (kind, indicator)
TTL checked + INTERVAL 30 DAY DELETE;

-- Flagged indicators only: listed, cytr's verdict isn't clean (FireHOL L1 lists bogons, which cytr scores
-- clean), and malicious or reputation >= 50 (drops ad/tracker hosts lists). For badges, hunts, RITA feed.
CREATE OR REPLACE DICTIONARY netsight.intel_dict
(
    indicator  String,
    verdict    String,
    reputation UInt8,
    feed_count UInt8
)
PRIMARY KEY indicator
SOURCE(CLICKHOUSE(QUERY '
    SELECT indicator, argMax(v, checked) AS verdict, argMax(r, checked) AS reputation, argMax(fc, checked) AS feed_count
    FROM (SELECT indicator, verdict AS v, reputation AS r, feed_count AS fc, listed AS l, checked FROM netsight.intel)
    GROUP BY indicator
    HAVING argMax(l, checked) AND argMax(v, checked) NOT IN (\'clean\', \'\')
       -- badge threshold: malicious, or reputation >= 50 (StevenBlack ad/tracker domains score 40)
       AND (argMax(v, checked) = \'malicious\' OR argMax(r, checked) >= 50)'))
LAYOUT(COMPLEX_KEY_HASHED())
LIFETIME(MIN 120 MAX 300);

-- ── First seen (the Investigator's NEW badges and "First ever") ─────────────────────────────────
-- When each remote IP, domain, hostname, network, country, port, service port and device first and
-- last appeared, keyed the way the Investigator groups them (investigator/server.py DIMS). Looking this up
-- for a list of keys is a primary-key read; the alternative, min(ts) over every retained connection,
-- reads all of netsight.conn (whose domain and hostname come from dictionaries at query time, so no
-- insert-time materialized view can key on them). Last in this file on purpose: the one-off fill below is
-- the heaviest statement here, and if it fails it must not keep the rest of the schema from applying.
CREATE TABLE IF NOT EXISTS netsight.first_seen
(
    dim   LowCardinality(String),
    key   String,
    first SimpleAggregateFunction(min, DateTime64(3, 'UTC')),
    last  SimpleAggregateFunction(max, DateTime64(3, 'UTC'))
)
ENGINE = AggregatingMergeTree
ORDER BY (dim, key)
TTL toDateTime(last) + INTERVAL 400 DAY DELETE;

-- One-off fill from the connections already kept, while the table holds nothing older than a day (a new
-- table, or a fill that failed before writing). Later schema runs skip it without reading netsight.conn:
-- the guard is a constant once its subquery runs. min/max make a repeat harmless. A fill cut off mid-write
-- (rare: the aggregation finishes before anything is written) leaves gaps, which show as extra NEW
-- badges; TRUNCATE netsight.first_seen and re-run the schema to refill it.
INSERT INTO netsight.first_seen
SELECT d.1 AS dim, d.2 AS key, min(ts) AS first, max(ts) AS last
FROM netsight.conn
ARRAY JOIN [('ip', rip), ('domain', domain), ('host', rname), ('org', if(asn = 0, '', toString(asn))), ('cc', cc),
            ('port', concat(proto, '/', toString(rport))), ('svcport', concat(proto, '/', toString(least(rport, local_port)))),
            ('device', mac), ('rdevice', rdevice)] AS d
WHERE d.2 != '' AND (SELECT count() FROM netsight.first_seen WHERE first < now() - INTERVAL 1 DAY) = 0
GROUP BY dim, key;

-- Then keep it current: every hour, every connection that ended in the last 3 hours. Ended, not started:
-- a long connection is recorded when it ends (or at the exporter's active timeout), possibly hours after
-- its start, and min(ts) still records that start. The 2-day bound on ts only lets ClickHouse skip old
-- partitions; connections longer than that are missed until the next one. The overlap covers a refresh
-- up to ~2h late. Keys seen since the last refresh aren't in the table yet; the Investigator treats a
-- missing key as first seen in the window it is showing, which is then true.
-- IF NOT EXISTS: a changed definition needs a DROP VIEW IF EXISTS netsight.first_seen_mv above it.
CREATE MATERIALIZED VIEW IF NOT EXISTS netsight.first_seen_mv
REFRESH EVERY 1 HOUR APPEND TO netsight.first_seen AS
SELECT d.1 AS dim, d.2 AS key, min(ts) AS first, max(ts) AS last
FROM netsight.conn
ARRAY JOIN [('ip', rip), ('domain', domain), ('host', rname), ('org', if(asn = 0, '', toString(asn))), ('cc', cc),
            ('port', concat(proto, '/', toString(rport))), ('svcport', concat(proto, '/', toString(least(rport, local_port)))),
            ('device', mac), ('rdevice', rdevice)] AS d
WHERE ts > now() - INTERVAL 2 DAY AND ts_end > now() - INTERVAL 3 HOUR AND d.2 != ''
GROUP BY dim, key;
