# Working on Netsight: rules for agents (and humans)

## This repository is public

Everything committed here, in any branch, commit message, PR, issue or screenshot, is world-readable
and stays in git history even after it is deleted. Netsight looks at a real network's traffic, so a
slip here publishes how that network is laid out and what is on it.

**Never commit anything that describes a real deployment:**
- addresses of a real network: IPv4 subnets, the delegated IPv6 prefix and `ipv6_prefix_id`s, a
  router's or DNS blocker's address, the site's public IPs, its ISP/ASN or location;
- MAC addresses, VLAN IDs and network names tied to a real site;
- hostnames, device names (often people's names: "Alice's iPhone"), local DNS suffixes, real domains
  or URLs of an install, user names or emails from the auth proxy;
- credentials of any kind, even "temporary" ones: ClickHouse passwords, `AUTH_PROXY_SECRET`, LLM API
  keys, threat-intel API keys, DNS blocker passwords, any Secret value;
- captured data: log lines, DNS names someone actually looked up, query results, flow records,
  ClickHouse dumps, or screenshots/recordings taken from a live install (screenshots come from
  `scripts/demo_data.py` only);
- the maintainer's own infrastructure: other private repo names, cluster or host names, internal paths.

**Use made-up values instead:** the documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`,
`203.0.113.0/24`, `2001:db8::/32`) or the networks already in `example/site.toml`, `example.com` /
`home.example.com`, invented device names (`nas`, `smart-plug-3`) and locally administered MACs
(`02:…`). Don't pick a "typical" home subnet such as `192.168.50.0/24` off the top of your head: it may
be the real one. When you paste a real log line into a test fixture or the README, rewrite every
address, name, MAC and looked-up domain in it first.

This applies to commit messages and PR descriptions too: describe a bug in generic terms ("a /32 entry
for a DNS VIP"), not with the values from the network where you found it.

## Build features generically, not for one network

Netsight is a Kustomize **base**. Each install is an **overlay** in its own repo, and everything
specific to one network lives in that overlay's `site.toml` (template: `example/site.toml`), rendered by
`scripts/render_site.py` into `site.sql` + `site.env`. The base must work unchanged for someone else's
network, router and DNS setup.

- **No site values in the base.** Subnets, VLANs, names, domains, URLs and sinkhole answers come from
  `site.toml`, never from `schema.sql`, Python, JS, YAML or dashboards. If a feature needs a new
  per-site value, add a setting: a key in `example/site.toml` (commented, with a safe default),
  handling in `render_site.py`, and a mention in the README.
- **Pluggable over hard-coded.** New inputs and integrations are modules picked by config, following
  the existing patterns:
  - a DNS/DHCP log format → a parser class in `dns_parsers.py`, registered by name in `PARSERS`, used
    from an `[[ingest]]` source;
  - a data source → a class registered in `SOURCES` in `ingest.py` (an HTTP API source also goes in
    `API_SOURCES` and implies the parser of the same name);
  - threat intel → a name in `PROVIDERS` in `intel_sync.py` plus its handling code, chosen under
    `[intel]`.
  Don't assume the reference setup (pfSense, Zeek, Loki, authentik, k3s): it is one supported option,
  and anything that depends on it must be optional, and the rest must keep working without it (without
  Loki only the Alerts tab fails). Vendor quirks (like pfSense pflow's NAT duplicates) are handled
  where they're documented as such, and must not break other exporters.
- **Tunables are settings.** Intervals, lags, thresholds, retention and sizes tuned on one network's
  traffic go in env/config with a sensible default, not as constants fitted to that network. The same
  goes for names other setups differ on, such as the auth proxy's user header.
- **Defaults are safe and private.** New features that send data outside the cluster are off unless
  the site turns them on, and the README says what leaves the network.
- **Cluster specifics are overlay patches.** StorageClasses, namespaces of the auth proxy or Grafana,
  pod/service CIDRs: keep a sensible default in the base and document the patch, as the README does.
- **Update `example/` and the README** with any new setting, so the example overlay stays complete
  and `tests/test_site.py` keeps rendering it.

## Before you commit or open a PR

1. `python3 -m unittest discover -s tests` (stdlib only, no ClickHouse needed). There is no CI: this
   is the gate.
2. `git add` your changes, then run the leak check against a real site, if you have one:
   `NETSIGHT_SITE=<overlay>/site.toml NETSIGHT_LEAK_EXTRA=<other identifying names, comma-separated> python3 -m unittest tests.test_site`
   - It scans only files git tracks, so a new file that isn't added yet is skipped.
   - It looks for the site's local domains, device names and MACs, URL hosts, sinkhole answers, the
     first three octets of each IPv4 subnet, and network and router names. It skips values under 4
     characters, generic names (`LAN`, `IoT`, `Guest`, …) and common subnets (`192.168.0`/`.1`,
     `10.0.0`, `172.16.0`). It never sees IPv6 prefixes, VLAN IDs, credentials, commit messages or PR
     text.
   - `NETSIGHT_LEAK_EXTRA` entries must be at least 4 characters (shorter ones raise an error).
   - Run against `example/site.toml` it always fails (the example values are tracked on purpose), so
     it only means something with a real site.
   A green result is necessary, not sufficient.
3. Read `git diff --cached` and the commit message once more with "would I post this publicly?" in
   mind, against the lists above.

If something sensitive was already committed or pushed, stop and tell the maintainer. Don't rewrite
history or force-push yourself. Removing it is the maintainer's call, and a pushed secret has to be
rotated whatever happens to the history.
