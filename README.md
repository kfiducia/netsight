# Netsight

Self-hosted network monitoring for a home or small-office network: which device looked up what, and
which device sent how much to where (each way), per VLAN. It keeps 45 days of raw history and 13 months
of rollups in ClickHouse, and comes with an investigation web app (pull up a device, an address or a
domain and see what it has been doing), Grafana dashboards, optional threat-intel matching and RITA
beacon hunting.

It runs on Kubernetes (developed on k3s) as a Kustomize **base**: this repo. Each install is an
**overlay** in a repo of your own that adds its `site.toml` and any storage or network specifics (see
[Installing](#installing)).

**You need:**
- a Kubernetes cluster on x86-64 nodes (the flow collector downloads a pinned amd64 goflow2 build from
  GitHub when its pod starts) with a default StorageClass (the base claims 121 GiB: 90 for ClickHouse,
  30 for RITA's ClickHouse, 1 for the Investigator) and a CNI that enforces NetworkPolicy;
- a router or firewall that exports flow records (NetFlow v5/v9 or IPFIX), so Netsight sees traffic;
- a DNS source: Pi-hole, AdGuard Home or dnsmasq logs/APIs, or Zeek DNS logs in Loki, plus DHCP leases
  if you want lookups tied to devices;
- an auth proxy in front of the web app (authentik, oauth2-proxy, …): it has no login of its own;
- Python 3.11+ and kubectl where you run the install steps.

Not ready to install? Try the web app on your laptop first: [Trying it with demo data](#trying-it-with-demo-data).

Netsight is a personal project shared as-is: it runs on one home network, and the reference setup below
is that network's. Maintenance is best-effort. Questions, bugs and pull requests:
[open an issue](https://github.com/kfiducia/netsight/issues). Report security problems privately,
not in an issue: [Report a vulnerability](https://github.com/kfiducia/netsight/security/advisories/new).

## What it looks like

The screenshots show a made-up home network (`scripts/demo_data.py`; see [Trying it with demo data](#trying-it-with-demo-data)).

**Overview:** traffic over the last 24 hours (download up, upload down; the orange block at 3 a.m. is
the NAS's offsite backup, in local time), and which network and device talks to what. Click anything to filter by it.

![Investigator overview: totals, traffic over time, and a VLAN → device → service flow diagram](docs/screenshots/overview.png)

**Remotes:** every address your devices talked to, with the hostname they looked up for it, the
network that owns it, how much went each way, and when it was first seen. Badges are your own traffic
labels ("Netflix", "Offsite backup").

![Remotes tab: remote IPs with hostnames, ports, owning network, bytes down and up, first and last seen](docs/screenshots/remotes.png)

**Hunts:** ready-made questions over the same data. Here the `intel` hunt finds a smart plug that
looked up and connected to a host on a threat list.

![Intel hunt: smart-plug-3 connected to a host listed as malicious in two feeds](docs/screenshots/hunt-intel.png)

**DNS:** every lookup a device made, with what came back, including the ones your blocker refused.

![DNS tab for the living-room TV, with two blocked tracking lookups](docs/screenshots/dns.png)

## How the data flows

```
router / firewall ── NetFlow / IPFIX → :2055 goflow2 → flow2ch.py ─────────┐
DNS: Pi-hole / AdGuard (log or API) / dnsmasq / Zeek via Loki → ingest.py ─┼─→ ClickHouse netsight.*
DHCP leases / IP-MAC snapshots ────────────────────────────────→ ingest.py ─┘     │
                                                       Investigator (investigator/) ┤
                                    Grafana dashboards (dashboards/build.py) ───────┤
   threat lists or cytr.io ← intel_sync.py (every 15 min) → netsight.intel ─────────┤
   RITA (rita/) ← rita_feed.py writes Zeek-format conn/dns logs hourly ─────────────┘
```

The reference setup it was built on: pfSense exporting pflow (IPFIX), a DNS-only Zeek sensor per VLAN,
and a small script snapshotting DHCP/ARP/NDP tables (the `net_hostmap` parser's format: one JSON object
per line, `{"ts": <unix seconds>, "ip", "mac", "host"}`, with `ip` and `mac` required), shipped to Loki by
a log forwarder. Those firewall-side pieces aren't
part of this repo; any flow exporter and any of the DNS sources above work instead.

## What's here

| Path | What it is |
|---|---|
| `kustomization.yaml`, `*.yaml`, `*.xml` | The base: ClickHouse, workers, Investigator, RITA, NetworkPolicies, and storage claims (cluster default StorageClass). |
| `example/` | A complete overlay to copy: `site.toml` (**everything specific to one network**: subnets/VLANs, IPv6 prefix IDs, DNS sinkhole answers, local domains, router name, device names, names and notes for addresses with no MAC, URLs, ingest sources, threat intel, LLM presets) and the `site.sql` + `site.env` that `scripts/render_site.py` generates from it. |
| `scripts/` | `render_site.py` (site.toml → site.sql + site.env), `vendor-base.sh` (copy this base into an overlay). |
| `schema.sql` | ClickHouse database (generic; runs after `site.sql`): raw tables, materialized views, rollups (`flows_1h`, `dns_1d`, `device_1d`), dictionaries (VLAN, ASN, device names, DNS answers, threat intel), and the `conn` view. |
| `ingest.py`, `dns_parsers.py` | The ingest worker: each `[[ingest]]` source in `site.toml` (Loki stream, tailed log file, re-read snapshot file, or AdGuard Home / Pi-hole v6 HTTP API) through a parser (Zeek DNS, net_hostmap, AdGuard Home, Pi-hole/dnsmasq, dnsmasq DHCP leases, Snort AppID, Zeek TLS/SSH/x509) into `dns_raw` / `hostmap_raw` and the AppID and crypto tables. DNS rows without a MAC get one from the leases/hostmap data. |
| `flow2ch.py` | goflow2 → ClickHouse. It drops pflow's WAN NAT duplicate records. |
| `asn_load.py` | Loads the IP→ASN table. |
| `intel_sync.py` | Checks new remote IPs and DNS names against threat intel (`[intel]` in `site.toml`: blocklists you choose, the cytr.io API, or off) and caches the verdicts. |
| `chauth.py`, `download.py` | What the workers share: signed-in ClickHouse requests, and downloads from other sites. |
| `investigator/` | The Investigator web app: stdlib Python server plus vanilla JS and ECharts. Every query is parameterised. |
| `rita/` | RITA v5 config, plus `rita_feed.py`, which turns Netsight data into Zeek logs for RITA. |
| `dashboards/build.py` | Generates the Grafana dashboard ConfigMaps for Grafana's sidecar (Overview, Device, Search, Flow map, Crypto): `python3 dashboards/build.py <overlay>/site.toml <out dir>`. |

The Investigator's **Alerts** tab reads firewall alerts from Loki (`LOKI_URL`, default
`http://loki-gateway.monitoring.svc.cluster.local`; set it with an overlay patch on the Investigator), from
streams labelled `source="network"` with `logtype` one of `snort`, `pfb_ip`, `pfb_dnsbl`, `zeek_intel` or
`zeek_notice` (the reference setup's Snort, pfBlockerNG and Zeek logs). With no Loki the tab shows an
error, and with no such streams it stays empty; everything else works without Loki.

## Installing

```sh
cp -r example ~/my-gitops/netsight          # your overlay, in a repo of your own
cd ~/my-gitops/netsight
$EDITOR site.toml                           # networks, DNS sources, sinkhole answers, local domains, URLs, intel
python3 <netsight>/scripts/render_site.py site.toml   # writes site.sql (seed data + netsight_* SQL functions) + site.env
<netsight>/scripts/vendor-base.sh .         # copies this base into ./base (base/VERSION = the commit)
kubectl kustomize . | less                  # then commit, and let Argo CD / Flux (or kubectl apply -k) deploy it
```

**ClickHouse passwords** come from a Secret `netsight-clickhouse-auth` in the `netsight` namespace with
four keys, `writer`, `grafana`, `investigator` and `rita`. Pods won't start without it. Create it once,
outside git (or with External Secrets / Sealed Secrets):

```sh
kubectl create namespace netsight
kubectl -n netsight create secret generic netsight-clickhouse-auth \
  --from-literal=writer=$(openssl rand -hex 24) --from-literal=grafana=$(openssl rand -hex 24) \
  --from-literal=investigator=$(openssl rand -hex 24) --from-literal=rita=$(openssl rand -hex 24)
```

Grafana's ClickHouse datasource then needs user `grafana` and the `grafana` key as its password.
ClickHouse reads the passwords at start: after changing the Secret, restart ClickHouse and the pods
that use it.

Instead of vendoring, the overlay's `resources` can point at this repo directly, pinned to a commit
(`https://github.com/kfiducia/netsight?ref=<commit>`), if your GitOps tool can reach GitHub. There are no
tagged releases yet; `main` is kept deployable.

What an overlay usually adds, as Kustomize patches (`example/kustomization.yaml` has the generators):
- **Storage:** the base's PVCs (`clickhouse-data` 90Gi, `investigator-data`, `rita-clickhouse-data`) use the
  default StorageClass. Bind them to specific volumes (e.g. local PVs with `Retain`) with patches.
- **Access:** the Investigator trusts the `X-authentik-username` header from an auth proxy, and its
  NetworkPolicy admits only the `authentik` namespace. Put it behind your proxy's Ingress, and patch the
  namespace if your proxy lives elsewhere. Never expose it without one.
- **Grafana** isn't part of this repo (`dashboards/build.py` only writes its dashboards). ClickHouse's
  NetworkPolicy admits Grafana only as a pod labelled `app.kubernetes.io/name: grafana` in the
  `monitoring` namespace; patch `clickhouse-ingress` if yours lives elsewhere.
- **File DNS sources** (Pi-hole/AdGuard logs): mount them into the `ingest` Deployment.
- **Flows:** `flows` listens on UDP 2055 as a hostPort; point the router's flow export at that node.

**DNS sources** are `[[ingest]]` tables in `site.toml` (see `example/site.toml`): Zeek via Loki, the
query log of AdGuard Home or Pi-hole/dnsmasq tailed from a file or polled from their HTTP API, plus a DHCP leases file so lookups
can be tied to a device's MAC. To try a log locally against a ClickHouse you can reach:

```sh
NETSIGHT_INGEST='[{"name":"pihole","source":"file","parser":"pihole","path":"-"}]' \
  CH_URL=http://localhost:8123 BACKFILL_HOURS=8760 python3 ingest.py < /var/log/pihole/pihole.log
```

**Polling the blocker's HTTP API instead** (`source = "adguard_api"` or `"pihole_api"`) avoids mounting
its log into the pod, which on Kubernetes is often not possible. The ingest pod asks the API every
`interval` seconds (default 30) for the lookups since the last one it stored, and only takes lookups
older than `LAG_SECONDS` (20 s in the base Deployment), so ones still being answered are read once
they're final. Keep `LAG_SECONDS` above the blocker's upstream timeout (a lookup that is still waiting
for its answer is missed or stored without one). The blocker's clock must not run behind the cluster's
by more than that (keep both on NTP): a lookup stamped earlier than a window the source has already
read is never picked up. A window spans at most `API_WINDOW_SECONDS` (600) so a backfill on a busy
network fits in the pod's memory.
- **AdGuard Home:** `GET /control/querylog` with HTTP basic auth (`username` + `password_env`; leave both
  out if the web UI has no login).
- **Pi-hole v6:** `GET /api/queries` with a session from `POST /api/auth` (`password_env`; with 2FA on,
  use an app password). The session is reused and renewed by the polls; when it expires the source logs
  in again. Pi-hole v5's `/admin/api.php` is not supported: use the `pihole` file source there. The v6
  API reports a lookup's status and reply type but not the answer addresses, so Pi-hole API rows have no
  answers (blocked ones get `0.0.0.0`, after the blocked CNAME target if any, whatever your blocking
  mode actually answered); the file source has them. Pi-hole's privacy level must be 0 ("show
  everything"): from level 1 the API hides domains and clients, and level 3 returns nothing at all.
  Each pod start opens one Pi-hole session (it expires after 30 idle minutes).
- `password_env` is the **name** of an environment variable, never the password: site.toml is
  committed. Put the password in a Secret and give it to the ingest Deployment with an overlay patch:

  ```yaml
  # kubectl -n netsight create secret generic netsight-dns-api --from-literal=PIHOLE_PASSWORD=...
  # (or a SealedSecret / External Secret), then in kustomization.yaml:
  patches:
    - target: {kind: Deployment, name: ingest}
      patch: |-
        - {op: add, path: /spec/template/spec/containers/0/env/-, value:
            {name: PIHOLE_PASSWORD, valueFrom: {secretKeyRef: {name: netsight-dns-api, key: PIHOLE_PASSWORD}}}}
  ```
- `url` is the web UI's base URL (`http://host:port`). Pi-hole's HTTPS uses a self-signed certificate
  unless you gave it one; set `verify_tls = false` for that, or use plain HTTP inside your network.
  Both mean anyone who can intercept that traffic can read the password (the source logs a warning for
  plain HTTP with a password). Redirects are refused, so credentials never follow one: give the final URL.
  `timeout` (seconds per request, default 30) and `page_size` (entries per request, default 1000) rarely
  need changing. A failing poll (wrong password, blocker down) is logged and retried with backoff.
- Resuming works like the file source: after a restart the source continues strictly after the newest
  stored lookup for its `name`, so nothing is stored twice. Switching an existing blocker from its file
  source to the API keeps the history if you keep the `name`. The first start reads `BACKFILL_HOURS`
  back (336 in the base Deployment), as far as the blocker still has them (Pi-hole's API serves its
  in-memory history, 24 hours by default).

**DNS servers that aren't yours.** A device that asks some other DNS server than the one you gave it is
skipping your blocking and your logs: a hard-coded 8.8.8.8, a VPN or browser setting, a phone still
using the DNS server of the network it was on before, or malware talking to its own resolver. Netsight
flags these from the server address each lookup went to (Zeek records it; the blockers' own logs don't,
so with only Pi-hole/AdGuard sources there is nothing to flag) and from flow records to port 853
(DNS-over-TLS, whose names stay hidden). A banner says how many devices did it in the last day, and
the DNS tab lists them with every name they asked; the `DNS server` filter (an address, or `other`,
`public`, `unlisted`, `local`) works there and, as DNS and DNS-over-TLS to that server, on connections.
If your router redirects all DNS to itself, those lookups are still answered by your resolver, but the
device's choice of server is what's recorded, so they still show up.

Which servers are yours is `dns.resolvers` and `dns.resolver_iids` in `site.toml` (each network's router
always is). Leave both out and any address on your networks counts as yours. Set them and a lookup to any
other device on your networks is flagged too, which is how a device quietly answering DNS for others
shows up. Routers usually answer on IPv6 as well: list their interface IDs (the last 64 bits of their
IPv6 addresses) in `resolver_iids` rather than the addresses, so a new prefix from your ISP doesn't make
every IPv6 lookup look foreign. DNS-over-HTTPS can't be told apart from other HTTPS by its flows and
isn't covered.

Set `tz` on dnsmasq/Pi-hole sources to the zone the log is written in: syslog timestamps have no zone,
and a wrong one future-dates rows, which moves the resume cursor ahead of real time. Pi-hole without
`log-queries=extra` can't separate two clients asking for the same name in the same instant (dnsmasq logs
one reply); everything else, including a device's paired A/AAAA lookups, is matched.

A new log format is one parser class in `dns_parsers.py` (`feed(line)` returns rows) plus an entry in
`PARSERS`. **Flows** come from goflow2 (NetFlow v5/v9 and IPFIX from any router; the base doesn't
enable goflow2's sFlow listener); note that
`flows_mv_v4` drops records with both interface indexes 0, which is pfSense pflow's NAT duplicate.

**Snort OpenAppID** (optional) names the application behind a connection ("Netflix", "Zoom", "SSH")
where Snort 2 runs on the router with the AppID preprocessor. Snort writes binary (unified2) logs, so a
converter on the router turns them into lines for your log forwarder; two `[[ingest]]` sources read them:
- `parser = "snort_appid"` → `netsight.appid_raw`: one JSON line per connection 5-tuple, app and minute,
  from the AppID alert log (`u2spewfoo appid.alerts` prints one event per alert; collapse them):
  `{"t": 1796694315.29, "src": "192.168.1.14", "dst": "104.18.10.47", "sport": 51888, "dport": 443,
  "proto": 6, "app": "HTTPS", "events": 12}` (`t` = the first alert, `events` = alerts covered,
  usually one per matching packet; about one per connection if your rules use flowbits to fire once per flow).
- `parser = "snort_appstats"` → `netsight.appid_stats`: `u2openappid app-stats.log.*` output as-is
  (`statTime="…",appName="…",txBytes="…",rxBytes="…"`), or `{"t", "app", "tx", "rx"}`. These are
  per-app totals for the whole sensor per stats period; Snort 2 doesn't split them by client.

AppID only covers traffic Snort inspects (an interface, possibly a VLAN filter), so an app name is
missing for connections it didn't see. Within that, a connection only gets an app name when an AppID
**rule** fires for it: the alert log holds rule matches, not everything the preprocessor recognises
(`appid_stats` does count everything). Rules written as `alert tcp $HOME_NET any -> $EXTERNAL_NET any`
label only outbound TCP, so UDP apps (QUIC, STUN, DNS) and traffic between your own networks stay
unlabelled. For those, add matching `udp` rules and write them `any -> any`. Connections
of a packet or two often can't be identified at all.

**Snort on a VLAN trunk:** traffic the router routes between two VLANs on that trunk crosses it twice
(once per VLAN), so Snort sees it twice. The app shown for each connection is unaffected (both copies
name the same app), but its `events` can be up to doubled, which only nudges the order of the app
filter's suggestions. `appid_stats` will count those apps' bytes twice, so the Apps tab's "Snort total"
for them is up to doubled (its per-device bytes come from the flow records and aren't). Traffic to and from the internet is seen once,
as long as Snort isn't also on the WAN side.

The forwarder must stamp each line with the time it ships it,
not the record's own time: a Loki source reads up to `LAG_SECONDS` (45 s) ago (or its own `lag`) and never looks back, so a
line stamped with a 5-minute-old period start would land behind it. That's why the record time is `t`:
forwarders such as Cyros take a numeric `ts` as the line's time (a numeric `ts` still parses, for
forwarders that don't). Emit in time order. Both tables
collapse re-reads only when ClickHouse merges, so query them with `FINAL` before summing.

In the Investigator, each connection Snort identified in the last 2 days shows its app (the
`netsight.appid_conn` dictionary on the `conn` view: the specific name, such as GitHub, over the protocol,
such as HTTPS). You can group and filter by `app`, and pick the "VLAN → device → app" diagram.

The **Apps** tab puts both tables in one place, over the page's whole time range rather than 2 days:
Snort's per-app totals (`appid_stats`) as a chart and a list with each app's share, and next to them,
from the flow records of the connections an AppID rule named (`appid_raw` joined on the connection), each
app's devices, connections and bytes, and a device-by-app list. Clicking an app filters the tab to it.
The totals are for the whole sensor, so only the time range and the `app` filter apply to them; the
device lists take every filter. Tiles show how much of the traffic has an app at all. Three settings
(Investigator env): `APPS_LOOKBACK_S` (default 21600) is how far before the range a connection's app is
looked up, since Snort names a connection near its start; `APPS_JOIN_MAX_S` (default 259200, 3 days)
limits the flow join to the end of a longer range, because it reads every flow record in it (the page
says when it does); `APPS_MAX_TIME_S` (default 60) is that join's ClickHouse time limit, so an auth
proxy in front must allow requests that long. Snort's totals always cover the whole range. On a busy
network, lower `APPS_JOIN_MAX_S` if the tab times out.

**TLS and SSH crypto** (optional) shows what each connection's handshake negotiated: TLS version, cipher
suite and key-exchange group (including post-quantum hybrids such as `X25519MLKEM768`), the server's
certificate, and for SSH the key exchange, cipher, MAC and host-key algorithms and both sides' software.
It comes from a Zeek that runs its TLS and SSH analyzers (a default Zeek does; the DNS-only sensor in the
reference setup doesn't) and ships `ssl.log`, `ssh.log` and `x509.log` as JSON. Three `[[ingest]]` sources
read them (`example/site.toml`):
- `parser = "zeek_ssl"` → `netsight.tls_raw` (45 days) and the daily `netsight.tls_1d` (13 months).
  JA3/JA4 client fingerprints are kept when a Zeek package adds them.
- `parser = "zeek_ssh"` → `netsight.ssh_raw` (13 months; there are few).
- `parser = "zeek_x509"` → `netsight.x509_raw`, joined to TLS rows by the leaf certificate's fingerprint.

Rows get the client's MAC from the line (`id.orig_h_mac` or `orig_l2_addr`, as for Zeek DNS) or, when it
has none, from the DHCP/hostmap data. Grading is in `schema.sql` and follows the standards, not any one
network: **broken** = SSL 2/3, NULL/export/anonymous/RC4/DES/3DES/MD5 suites, SSH-1 and arcfour/DES/blowfish
ciphers; **weak** = TLS 1.0/1.1, RSA or static DH key exchange (no forward secrecy), curves under 256 bits, SHA-1 SSH key
exchange or host-key signatures (`ssh-rsa`, `ssh-dss`) and MD5/SHA-1 SSH MACs; **legacy** = CBC suites and
ciphers. Certificates are flagged for MD5/SHA-1 signatures (not on CAs), RSA under 2048 bits, DSA, EC under
256 bits, or being expired when used.

Zeek logs a key-exchange group (`curve`) only when one was negotiated, so `netsight_tls_kx(cipher, curve,
resumed)` names the key exchange either way: the group, else what the suite says (`RSA key transport` for
`TLS_RSA_*`, whose secret is only as strong as the certificate's key, `DHE (finite field)`, whose size Zeek doesn't
log, `static DH`, or `resumed session`). The key-exchange tables use it, with the certificate keys RSA key
transport relied on and the devices behind anything not ok.

**Other protocols** (optional; parsers `zeek_smb`, `zeek_kerberos`, `zeek_ntlm`, `zeek_rdp`, `zeek_snmp` →
`netsight.proto_crypto_raw`) add scorecard rows and a table for SMB (SMB1; 2.0/2.1 without encryption support;
SMB 3 unencrypted; unsigned), Kerberos tickets with RC4/DES, NTLM use, RDP without TLS, and SNMP v1/v2c. Zeek
doesn't log the SMB dialect itself, so `zeek_smb` reads `netsight_smb.log` (`ts`, `uid`, `id.*`, `dialect`,
`encrypted`, `signed`) from a small Zeek script that records them from the negotiation (the reference setup's
is in its router repo; any script writing those fields works). The other four read Zeek's stock logs, but
those carry user names, RDP cookies and SNMP community strings: Netsight never reads those fields, and the
reference setup ships copies made with Zeek log filters (`Log::add_filter` with `$include`) so they never leave
the sensor. Zeek writes some of these lines only when the connection ends (QUIC's `ssl.log` lines, typically a
minute or more after their `ts`; SMB sessions much later), and a forwarder that dates lines by `ts` puts them
behind a Loki source's cursor, where they're skipped: give those sources `lag = 900` (seconds behind now to read,
default `LAG_SECONDS`), at the price of data 15 minutes late. Connections longer than the lag are still missed,
and raising `lag` on a running source pauses it for about the new lag and doesn't recover lines it already skipped.
`ssl.log`'s optional `transport` field (tcp/udp, from the same script) labels QUIC and DTLS. SNMP
v1/v2c can show both here and under unencrypted protocols (by port), which is expected.

The scorecard adds a separate **quantum-vulnerable** status for what is safe today but scheduled for retirement
because a quantum computer would break it (NIST IR 8547's transition plan, a draft when this was written and
guidance for US federal systems: 112-bit security such as RSA-2048
deprecated after 2030, and all classical RSA, ECDSA/EdDSA and ECDH/x25519 disallowed after 2035): classical-only
TLS key exchange, RSA/ECDSA/EdDSA certificates, and SSH's classical key exchange and host keys. Key exchange
matters first, since recorded traffic can be decrypted later; a signature only has to be replaced before such a
computer exists. It is kept apart from weak/broken so it doesn't drown out what is attackable today.

The Investigator's **Crypto** tab (and the Ask tab's `crypto` tool) shows it with the usual time range and
filters (device, VLAN, and the server's IP, hostname, domain or port; `lip` is the client). It opens with a
**scorecard** that lists every check with its connections and devices, zeros included ("TLS 1.0/1.1: 0",
"RSA key under 2048 bits: 0"), so an absence is stated rather than implied, then totals, TLS versions
over time, devices and servers on old crypto, your own TLS servers, cipher suites, key exchange, SSH sessions,
certificates, devices and servers that aren't post-quantum (with who lacks it: the device, some apps on it, or
the site, worked out from which devices and servers do post-quantum with anyone else), and unencrypted
protocols, worst first. The **Quantum** tab is the post-quantum view on its own: TLS and SSH connections
that used classical key exchange (what could be recorded now and decrypted later), the post-quantum share over
time, devices with who lacks it, TLS servers/sites and SSH servers that never negotiated post-quantum, and each
classical connection (device, destination, key exchange) marked by whether that destination did post-quantum
with another device. The Grafana
**Netsight — Crypto** dashboard has the same plus a 13-month trend: the shares of TLS 1.3 and post-quantum key exchange, devices and
servers on old crypto, your own TLS services (NAS, printer and camera UIs) and the worst they negotiated,
cipher suites, key-exchange groups, a 13-month trend, every SSH session, certificates, and connections to
ports of unencrypted protocols (Telnet, FTP, HTTP, SNMP...; that table needs only flow records). The Device
dashboard lists what one device negotiated. Things to know when reading it:
- It is passive: it shows what was used, not what a server would still accept. A server that allows TLS 1.0
  looks fine while every client picks 1.3; scan your own servers for that
  (`nmap --script ssl-enum-ciphers -p 443 <address>`).
- `ssl.log` covers TLS on any port and inside other protocols (QUIC, STARTTLS, DTLS), so this is all TLS,
  not just HTTPS.
- TLS 1.3 encrypts the certificate, so certificates only come from TLS 1.2 and older handshakes.
- Client and server agree on the parameters, so a weak result means at least one side is old: when the same
  server shows up as fine for other devices, it's the client.
- Only traffic the sensor sees is covered (traffic between two devices on the same VLAN usually isn't).
- Nothing is sent outside your network.

**Threat intel** is `[intel]` in `site.toml`, and is off unless you set it:
- `provider = "lists"` downloads the plain-text lists you name (`[[intel.lists]]`: FireHOL netsets,
  abuse.ch host files, adblock `||name^` lists) each run and matches them in the cluster, so nothing about
  your traffic leaves the network. A list that fails to download skips that run, rather than marking
  everything clean. Redirects are followed to public addresses only: for a list on your own web server, give
  its final URL.
- `provider = "cytr"` sends each new public IPv4 address and DNS name to the cytr.io API. The
  Investigator's drawer also looks up what you open there, from your browser.
- Switching a provider off keeps already-flagged badges until their rows expire (30 days); run
  `TRUNCATE TABLE netsight.intel` to clear them sooner.

**Ask** (the question bar at the bottom of every Investigator tab, `POST /api/ask`) answers a question in
plain English ("which device uploaded the most last night, and to where?") with the LLM from **AI settings**, which must support
OpenAI-style tool calling (Ollama, llama.cpp with `--jinja`, vLLM, oMLX, OpenRouter and most cloud APIs
do). The model calls read-only tools, namely the queries behind the tabs and hunts, the "What is it?" fact
sheet, and one `SELECT` over the netsight database, then answers from what came back. Under each answer
the page shows every step: the tool, its arguments, any SQL, and the rows the model saw.
- **Asking about what's on screen:** with "About this view" ticked (the default), a question also
  carries the tab you're on, its time range, scope and filters, and the item open in the details panel,
  so "why is this uploading so much?" means the device you're looking at. Answers open in a panel above
  the bar; the Ask tab shows the same conversation full-page.
- **What leaves the network:** with a cloud LLM, your question and the results of every query the model
  runs (device names, hostnames, DNS lookups, addresses, traffic volumes). With a model on your own network,
  nothing. A deployment-wide default LLM (`LLM_URL`/`LLM_MODEL` on the Investigator) is used by Ask too,
  for every user who hasn't saved their own, so keep that default a model on your network.
- **Why it can't change anything:** no tool writes. The model's SQL is sent to ClickHouse as an HTTP GET,
  which ClickHouse always runs read-only, as the Investigator's `investigator` user (SELECT on netsight
  only, no `url()`/`file()`/`remote()`, capped time and memory). The Investigator also refuses anything but
  one `SELECT`, and table functions that reach outside the database.
- **Addresses with no MAC** (a VPN tunnel's far end, a cloud relay that forwards internet traffic in, a
  load balancer's VIP) show as `ip:<address>` and are easy for the model to misread. Name them in
  `site.toml` `[addresses]`, with an optional one-line `note` (300 characters at most) saying what the
  address really is, e.g. `"203.0.113.20" = { name = "cloud-relay", note = "forwards internet traffic on
  tcp/8080 to the nas, masqueraded" }`. The name labels that address everywhere (it wins over
  `router_name`), and the name and note ride along, as `site_notes`, with any tool result or question
  that mentions the address, marked as your own configuration rather than data from the network. With a
  cloud LLM the notes are sent to it like the rest of the results.
- **Text in your traffic can try to steer the model.** A DNS name or hostname is written by whoever owns
  it. The model is told to treat them as data, but it can still be misled into a wrong answer; that's
  what the steps under each answer are for. A wrong answer is the worst case: nothing it can call
  changes data or sends anything anywhere except to your LLM.
- **Settings** (Investigator env, via an overlay patch): `ASK_SQL=0` drops the SQL tool (the model keeps
  the fixed queries); `ASK_MAX_STEPS` (default 8) model turns that may call tools; `ASK_TIMEOUT_S` (240)
  for a whole question, so an auth proxy in front must allow requests that long; `ASK_RESULT_CHARS`
  (12000) of each tool result sent to the model. Each user runs one question at a time.

**Agent API** (`POST /api/agent/investigate`, off by default) lets another security tool on your network,
such as an alert console or a SOAR agent, ask Netsight to investigate one alert. It runs the same Ask tool
loop with an investigation brief: what each address really is (a device, a router, or a tunnel, relay or NAT
address hiding the sender), the traffic between the two ends, whether the path the traffic arrived on should
be reachable from where it came from, and whether the destination runs what the alert targets.
- **Turning it on:** set `AGENT_API_TOKEN` (from a Secret; a random string of at least 32 characters, or the
  endpoint stays off) on the Investigator, and
  admit the caller in the `investigator-ingress` NetworkPolicy (patch it in your overlay). The caller sends
  `Authorization: Bearer <token>`. The auth proxy's user header doesn't open this path, and the token
  doesn't open the rest of the API. With no token set, the endpoint answers 404.
- **Which model:** `AGENT_LLM_USER`'s saved AI settings, else the deployment default `LLM_URL`/`LLM_MODEL`
  (never settings saved with no user name). Name a user nobody signs in as: whoever can sign in as
  `AGENT_LLM_USER` can repoint agent requests at another model, and a cloud model there sends every
  investigated alert and tool result off the network with no one in the loop. Only the fixed queries are offered, not the free-form SQL tool:
  `AGENT_SQL=1` adds it (when `ASK_SQL` is on). Errors from the LLM go to the investigator log; the caller
  gets "investigation unavailable". Generate the token with `openssl rand -hex 32`.
  The same tool-calling requirement as Ask applies. One investigation runs at a time (a second gets 503).
- **Request:** `{"alert": {…the alert's fields…}, "context": "what the caller already knows"}` (32 KB at
  most). Both are wrapped as data in the brief, never as instructions. Allow `ASK_TIMEOUT_S` (240 s) plus a
  margin before timing out.
- **Response:** `{assessment: likely_benign|suspicious|malicious|unknown, summary, evidence[], exposure,
  next_steps[], steps[], structured, truncated, model, remote, ms, turns}`. **`assessment` is the model's
  word and text in the alert (hostnames, URLs, payload names) can steer it: use it to prioritise, never to
  auto-close, suppress or allow-list.** `steps` lists each tool the model ran, its row count and
  whether it failed: not the rows, the arguments or error text. `structured: false` means the model didn't
  answer in the asked-for form, and `summary` holds its raw text. `truncated` means the alert or context was
  cut to fit the brief.
- **What leaves the network:** to the caller, the conclusion. It's written by the model, which can read
  anything Ask can, so it can quote addresses, names, lookups and counts. Text in the alert can try to
  steer what it quotes, just as text in your traffic can steer Ask. Treat the token as read access to
  Netsight, and don't post conclusions anywhere outsiders read. To the LLM, as with Ask: nothing if it's on
  your network. The `lookup` tool looks addresses up with your `[intel]` provider (cytr.io unless you chose
  `lists` or `none`), as the "What is it?" panel does.

## Trying it with demo data

`scripts/demo_data.py` fills a scratch ClickHouse with two days of a made-up network (12 devices, three
VLANs), through the same tables and views real data goes through, and writes the four traffic labels
seen in the screenshots. Every device and name is invented; the one "malicious" host is in the
documentation range `203.0.113.0/24`. Run it once per fresh container (a second run doubles the flows).

```sh
docker run -d --name netsight-demo -p 127.0.0.1:8123:8123 -e CLICKHOUSE_SKIP_USER_SETUP=1 \
  clickhouse/clickhouse-server:26.8.36.3
docker cp example/site.sql netsight-demo:/tmp/ && docker cp schema.sql netsight-demo:/tmp/
docker exec netsight-demo clickhouse-client --multiquery --queries-file /tmp/site.sql /tmp/schema.sql
export CH_URL=http://localhost:8123 LABELS_FILE=/tmp/ns-labels.json
python3 scripts/demo_data.py
CH_USER=default STATIC_DIR=investigator REQUIRE_USER=0 LISTEN_HOST=127.0.0.1 SETTINGS_FILE=/tmp/ns-settings.json \
  NETSIGHT_INTEL='{"provider":"lists"}' python3 investigator/server.py
# then open http://localhost:8080
```

Both listen on this machine only (`127.0.0.1`), which matters: the container's `default` user has no
password, and `REQUIRE_USER=0` turns off the Investigator's sign-in check. Never run it that way where
anyone else can reach it. `NETSIGHT_INTEL` turns on the `intel` hunt; with `lists` nothing is looked
up outside your machine. The Alerts tab shows a "loki query failed" error here (it reads Loki): ignore it.

## Security

Read this before exposing the Investigator to anyone.

- **Sign-in is the auth proxy's job.** The Investigator takes the user name from a header the proxy sets
  (`AUTH_USER_HEADER`, default `X-authentik-username`; oauth2-proxy uses `X-Forwarded-User`). Anyone who
  can reach the pod's port directly can send that header too. So:
  - Your CNI must **enforce** NetworkPolicy (k3s, Calico and Cilium do; plain flannel does not), and the
    Investigator's policy must admit only your proxy's namespace (patch it in your overlay).
  - Better, also set `AUTH_PROXY_SECRET` on the Investigator and have the proxy send it as
    `X-Netsight-Proxy-Secret`. Requests without it are refused, wherever they come from.
  - The proxy must *replace* any user header the client sent, not add a second one. The Investigator
    refuses requests that carry the header twice.
  - User names must match `AUTH_USER_PATTERN` (default: letters, digits and `. _ @ + -`, up to 128
    characters). Widen it if your logins contain spaces or non-ASCII letters.
- **The agent API** (`AGENT_API_TOKEN`) is a second way in, by bearer token instead of the proxy, with read
  access to everything Ask can see (through the model's answer). Keep the token in a Secret, admit only the
  caller in NetworkPolicy, and leave it unset if nothing calls it.
- **`LABEL_EDITORS`** (comma-separated user names) limits who can change the shared traffic labels and
  network names. Default: every signed-in user.
- **AI settings.** Each user's API key is stored in plain text in `settings.json` (mode 0600) on the
  Investigator's volume, so volume backups contain it. A saved key is only ever sent to the server it was
  saved for: changing the URL's host drops it. User-entered AI URLs can't reach the cluster, the node
  or your LAN: loopback, link-local, `LLM_BLOCKED_NETS` (default: k3s's pod and service ranges) and the
  pod's and the API service's own /16s are always refused, and so are private (RFC 1918, ULA), CGNAT
  and other non-public addresses and the node's own addresses (`NODE_IP`), unless `llm_allowed_nets`
  in `site.toml` (`LLM_ALLOWED_NETS`) lists them. The node stays refused inside an allowed subnet:
  only an entry for its address alone (`/32`, `/128`) allows it, and that opens every port on it
  (kubelet, API server) to users' URLs, so for an LLM on the node prefer a preset. The site's
  `llm_presets` and `LLM_URL` may be on the LAN or the node without an allow-list entry (same scheme,
  host and port only, and they follow that name's DNS, so it must be a name you control). `NODE_IP`
  comes from `status.hostIPs` (Kubernetes 1.30 or newer; on older clusters patch it to
  `status.hostIP`); patch it in your overlay to add the node's other addresses (a second interface,
  a public IP the pod can hairpin to). IPv4 addresses inside
  IPv6 ones (mapped, NAT64, 6to4, Teredo) are checked too, every resolved address must pass, and the
  call connects only to the addresses that were checked. Set `LLM_BLOCKED_NETS` to your cluster's pod
  and service CIDRs if they aren't k3s's; setting it also turns off the automatic /16s, which you need
  if your pod network overlaps your LAN (e.g. Calico's 192.168.0.0/16) and your LLM is on the LAN.
- **ClickHouse** users have passwords (the Secret above); `default` has none but only answers inside
  the ClickHouse pod (the dictionaries and `kubectl exec ... clickhouse-client` use it; so does
  `kubectl port-forward`, so treat those RBAC rights as full database access). `grafana` and
  `investigator` can only read the netsight database: no other databases, no `url()`/`file()`/`remote()`,
  and they can't raise their memory or time limits. The NetworkPolicy also limits who can connect.
- The page loads nothing from other sites: ECharts and the fonts are vendored in `investigator/vendor/`
  (with their licenses) and served by the Investigator. With `[intel] provider = "cytr"`, the browser
  does look up what you open at cytr.io.
- **Containers run as non-root** (the Investigator's one-time `own-data` init step is the only root
  step: it hands its data directory to `nobody`). The Investigator's root filesystem is read-only.
- **The Investigator's egress** is limited by NetworkPolicy to cluster DNS, its ClickHouse servers, the
  `monitoring` namespace (Loki) and anything outside the cluster's pod/service CIDRs (`10.42.0.0/16`,
  `10.43.0.0/16` for k3s; patch `investigator-egress` in your overlay for other clusters). That wall is
  against other pods: the node's own IP (kubelet, API server) and your LAN are outside those ranges and
  stay reachable by the pod, so the in-app LLM URL check (private addresses and `NODE_IP` refused) is
  what keeps a user away from them.

## Upgrading

Pull a newer `main`, then in your overlay re-run `vendor-base.sh` (or move the pinned commit) and
`render_site.py`, since new settings may appear in `example/site.toml` and new `netsight_*` functions in
`site.sql` (an old `site.sql` keeps working, but `[addresses]` names only apply once it's re-rendered). Review the `kubectl kustomize`
output before committing: a change to `netsight-code` restarts the flow and DNS workers (the flow worker
holds about 2.5 minutes of records in memory), while Investigator-only changes restart just the
Investigator. Changing `site.toml` also restarts ingest and the Investigator; changing the ClickHouse
config or users restarts ClickHouse. The flow worker listens on a hostPort, so it drops flow exports
while it restarts.

Since `llm_allowed_nets` was added, a user's saved LLM URL that resolves to a private (LAN) address
is refused unless it's one of your `llm_presets` (same scheme, host and port) or `llm_allowed_nets`
covers it; a user's URL on the node itself needs the node's address as a `/32` entry. The Investigator logs
`NOTE: <user>'s saved LLM URL is refused now` at start for each one, including `AGENT_LLM_USER`'s.

The schema is applied by a Job (`netsight-schema`) that Argo CD recreates on every sync. With Flux or
`kubectl apply -k`, delete that Job before applying a change to `schema.sql` or `site.sql` (Flux: set
`force: true` on the Kustomization), or the apply fails on the Job's immutable template.

## Development

`python3 -m unittest discover -s tests` (stdlib only, no ClickHouse needed). `tests/test_site.py` checks
the example overlay renders and builds; set `NETSIGHT_SITE=<overlay>/site.toml` to also check that none
of a real site's values have been written into the base. `scripts/demo_data.py` (above) gives the
Investigator something to show.

## License

MIT (see `LICENSE`). Bundled third-party files keep their own licenses: ECharts (Apache-2.0) and the
IBM Plex and Archivo fonts (SIL OFL 1.1), in `investigator/vendor/`.
