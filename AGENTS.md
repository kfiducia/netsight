# Working on Netsight: rules for agents (and humans)

## This repository is public

Everything committed here, in any branch, commit message, PR, issue or screenshot, is world-readable
and stays in git history even after it is deleted. Netsight looks at a real network's traffic, so a
slip here publishes how that network is laid out and what is on it.

**Never commit anything that describes a real deployment:**
- addresses or subnets of a real network (IPv4/IPv6 prefixes, a router's or DNS blocker's address,
  public IPs), MAC addresses, VLAN IDs and names tied to a real site;
- hostnames, device names, local DNS suffixes, real domains or URLs of an install;
- credentials of any kind: passwords, API keys, tokens, Secret values, even "temporary" ones;
- captured data: log lines, query results, flow records, ClickHouse dumps, or screenshots taken from a
  live install (screenshots come from `scripts/demo_data.py` only);
- the maintainer's own infrastructure: other private repo names, cluster or host names, internal paths.

**Use made-up values instead:** `192.168.x.0/24`-style examples or the documentation ranges
(`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`), `example.com` /
`home.example.com`, invented device names (`nas`, `smart-plug-3`). When you paste a real log line into
a test fixture, rewrite every address, name and MAC in it first.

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
  - a DNS/DHCP log format → a parser class in `dns_parsers.py` + an entry in `PARSERS`, used from an
    `[[ingest]]` source;
  - a data source → a class in `SOURCES` in `ingest.py`;
  - threat intel → a `provider` in `intel_sync.py` (`PROVIDERS`), chosen under `[intel]`.
  Don't assume the reference setup (pfSense, Zeek, Loki, authentik, k3s): it is one supported option,
  and anything that depends on it must be optional, and the rest must keep working without it (without
  Loki only the Alerts tab fails).
- **Defaults are safe and private.** New features that send data outside the cluster are off unless
  the site turns them on, and the README says what leaves the network.
- **Cluster specifics are overlay patches.** StorageClasses, namespaces of the auth proxy or Grafana,
  pod/service CIDRs: keep a sensible default in the base and document the patch, as the README does.
- **Update `example/` and the README** with any new setting, so the example overlay stays complete
  and `tests/test_site.py` keeps rendering it.

## Before you commit or open a PR

1. `python3 -m unittest discover -s tests` (stdlib only, no ClickHouse needed). There is no CI: this
   is the gate.
2. Run the leak check against a real site, if you have one:
   `NETSIGHT_SITE=<overlay>/site.toml NETSIGHT_LEAK_EXTRA=<other identifying names, comma-separated> python3 -m unittest tests.test_site`
   It fails if any value from that `site.toml` appears in a tracked file. It only knows what is in
   `site.toml`, so it can't catch everything: also read your own diff for anything from the lists above.
3. Read `git diff --cached` and the commit message once more with "would I post this publicly?" in mind.

If something sensitive was already committed, stop and tell the maintainer. Removing it from history
is a force-push and a judgement call, and a pushed secret has to be rotated anyway.
