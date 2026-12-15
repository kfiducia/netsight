# Security policy

## Reporting a vulnerability

Please report security problems privately, not in a public issue:
[Report a vulnerability](https://github.com/kfiducia/netsight/security/advisories/new) (GitHub private
vulnerability reporting). Include what you found, how to reproduce it, and which commit you tested.

Netsight is a personal project maintained on a best-effort basis. I aim to acknowledge reports within a
week; how soon a fix lands depends on the problem. When an advisory is published for it, it credits you
unless you'd rather not be named.

## Supported versions

There are no releases yet: fixes land on `main`, which is kept deployable. If you run Netsight, track
`main` (see "Upgrading" in the README).

## Scope

In scope: anything in this repository, in particular the Investigator web app (`investigator/`), its
authentication (the trusted user header and `AUTH_PROXY_SECRET`), the ClickHouse users and grants, the
NetworkPolicies, and the ingest and flow workers.

Out of scope: your own auth proxy, Kubernetes cluster, router, and the third-party services Netsight can
talk to (cytr.io, an LLM API you configure). The README's demo setup (`REQUIRE_USER=0`, ClickHouse's
passwordless `default` user) is deliberately unauthenticated and only listens on 127.0.0.1. Bugs in
the bundled third-party files under `investigator/vendor/` belong with their upstream projects. The
README's "Security" section explains which parts of a deployment Netsight relies on you to secure.

---

The sections below are a threat model for reviewers: what matters here, what counts as a finding, and
what doesn't. Threat model last derived from commit `52cb61d` on 2026-12-15; re-derive when trust
boundaries change (auth, NetworkPolicies, ClickHouse users, new outbound calls, new API routes).

## System and Scope

Netsight records which device on a home or small-office network looked up what (DNS) and sent how much
to where (NetFlow/IPFIX), stores it in ClickHouse, and serves an investigation web app over it.

| Component | What it does | Deployed as |
|---|---|---|
| `investigator/server.py` + `app.js` | Web app and JSON API; "What is it?", Ask (LLM tool loop), agent API | Deployment, `investigator.yaml` |
| `flow2ch.py` (behind goflow2) | Flow records to `netsight.flows_in` | Deployment `flows`, UDP 2055 hostPort, `workers.yaml:49-119` |
| `ingest.py`, `dns_parsers.py` | DNS/DHCP logs from Loki, files or Pi-hole/AdGuard APIs to ClickHouse | Deployment `ingest`, `workers.yaml:5-47` |
| `intel_sync.py`, `asn_load.py` | Threat intel (lists or cytr.io) and IP-to-ASN, written to ClickHouse | CronJobs, `workers.yaml:121-208` |
| `rita/rita_feed.py` + RITA | Beacon hunting on its own ClickHouse | `rita.yaml` |
| ClickHouse | All data; users in `users.xml` | StatefulSet, `clickhouse.yaml` |
| `dashboards/build.py` | Grafana dashboards (Grafana itself is the operator's) | ConfigMaps |

This repo is a Kustomize base (`kustomization.yaml`); each install is an overlay in another repo that
supplies `site.toml`, Secrets and cluster-specific patches. No Service is exposed outside the cluster by
the base: the Investigator is reached through the operator's auth proxy, and the flow collector listens
on the node's UDP 2055. Whether a given install's proxy faces the internet is unknown here. Owner: the
repository maintainer (single maintainer, best effort).

## Threat Model and Trust Boundaries

**Assets.** The traffic history itself (who visited what, device names, often people's names); per-user
LLM API keys in `settings.json` on the Investigator volume; ClickHouse and other credentials (Secret
`netsight-clickhouse-auth`, `AUTH_PROXY_SECRET`, `AGENT_API_TOKEN`, DNS API passwords by `password_env`);
the integrity of stored data and of conclusions drawn from it; the cluster behind the Investigator.

**Trusted.** The operator and anything they configure: overlay, `site.toml`, env vars, Secrets,
`LLM_URL`, ingest source URLs, blocklist URLs. The auth proxy, for the user name it asserts. Cluster
admins (kubectl exec/port-forward to ClickHouse is full database access, per the README).

**Attacker-controlled inputs.**
- Anything a device on the network, or a remote party, can put in DNS names, hostnames, DHCP names,
  TLS/SSH fields, log lines and alerts: anyone who owns a domain a device looks up controls that text.
  It reaches ClickHouse, the Investigator UI, Grafana, and LLM prompts.
- Flow records: anyone who can send UDP to the node's port 2055 (`workers.yaml:107`).
- HTTP requests to the Investigator from anything that can reach port 8080.
- A signed-in user's own requests: filters, label rules, LLM URL/key, Ask questions and history.
- Agent API request bodies (alert and context), and LLM responses (the model can be steered by the
  above).
- Responses from cytr.io, downloaded blocklists, iptoasn.com, Loki.

**Boundaries and the controls that enforce them.**

| Boundary | Control |
|---|---|
| Network to Investigator | `investigator-ingress` admits only the proxy's namespace (`investigator.yaml:110-121`); CNI must enforce it |
| Proxy to Investigator (identity) | `Handler.authenticate` (`investigator/server.py:3076-3091`): optional `AUTH_PROXY_SECRET` in `X-Netsight-Proxy-Secret` (constant-time), single `AUTH_USER_HEADER` value, `AUTH_USER_PATTERN`, `REQUIRE_USER` |
| Browser to state-changing POST | `do_POST` (`server.py:3137-3142`): `Content-Type: application/json` (a cross-origin JSON POST needs a CORS preflight, never answered) is the real control; `Sec-Fetch-Site` must be same-origin/none, but a missing header counts as same-origin (`server.py:3139`); body size caps (`server.py:3143-3153`) |
| Agent caller to agent API | `agent_post` / `agent_authorized` (`server.py:3156-3176`, `2951-2960`): off unless `AGENT_API_TOKEN` (32+ chars, `server.py:2908-2911`); bearer compared constant-time; response omits rows, tool arguments and DB errors (`server.py:3031-3042`). The token is still read access to Netsight through the model's answer (README "Agent API"): `summary`/`evidence` are the model's own text, and the caller's alert/context steers it |
| Signed-in user to shared labels/network names | `_require_label_editor` (`server.py:1618-1620`) when `LABEL_EDITORS` is set |
| User input to SQL | Typed ClickHouse query parameters (`Q.p`, `server.py:284-291`; `ch`, `server.py:218-239`); filter keys allow-listed (`FILTERS`, `server.py:142-169`) |
| Model-written SQL (Ask) | HTTP GET so ClickHouse runs it read-only, row/time caps (`ch_readonly`, `server.py:2529-2555`); `investigator` user grants (`users.xml:58-66`). `readonly=2` would let the query override any setting except the three constrained ones, so `ask_sql_text`'s refusal of `SETTINGS`/`FORMAT`/`OUTFILE` and of more than one statement (`server.py:2517-2522`) is what keeps the row and time caps in place. Only its table-function deny-list is for clear errors (`server.py:2501-2503`, `2510-2511`) |
| User-entered LLM URL to cluster (SSRF) | `resolve_llm_url` (`server.py:1901-1938`): refuses loopback, link-local, multicast, unspecified, reserved and `LLM_BLOCKED_NETS` (`server.py:1928-1930`, `85-86`), plus /16s around the API service and pod address only when `LLM_BLOCKED_NETS` is unset (setting it drops them; `_cluster_nets`, `server.py:89-115`; the pod /16 comes from `POD_IP` or, since no manifest sets it, the pod's hostname lookup, `server.py:100-103`). Private/LAN addresses and the node's IP are not refused; connection pinned to checked addresses, no redirects or proxies, size and time caps (`_pinned_post`, `server.py:1978-2012`); second wall `investigator-egress` allows `0.0.0.0/0` except the k3s pod/service /16s (`investigator.yaml:146-149`), and also every pod in the `monitoring` namespace on all ports and both ClickHouse pods (`investigator.yaml:140-145`), so for those it doesn't back up the in-app check |
| Saved API key to other hosts | Key kept only when the origin is unchanged (`api_settings_save`, `server.py:2061-2067`); never returned, only a hint (`server.py:2029-2039`); scrubbed from errors (`server.py:2096-2097`) |
| Network text to the browser | `esc()` before `innerHTML` (`investigator/app.js:88`); CSP without inline script, `frame-ancestors 'none'` (`server.py:3066-3069`), nosniff and other headers on every response (`server.py:3096-3111`); vendored ECharts pinned by SRI (`investigator/index.html:11`) |
| Network text to the LLM | Fenced as data (`api_explain`, `server.py:2310-2314`; `AGENT_BRIEF` and `_agent_data`, `server.py:2920-2939`); tools are read-only |
| Workers to ClickHouse | `writer` user limited to `netsight.*` plus function/dictionary rights (`users.xml:37-48`); credentials sent only to `CH_URL` as headers (`chauth.py:21-27`) |
| Pods to ClickHouse | `clickhouse-ingress` admits netsight pods and Grafana (`base.yaml:16-31`); `rita-clickhouse-ingress` (`rita.yaml:86-96`); `default` user only from localhost (`users.xml:31-36`); start refused on empty passwords (`clickhouse.yaml:40-47`, `rita.yaml:49-57`) |
| Pods to RITA's ClickHouse | `rita-clickhouse-ingress` admits any pod in the namespace (`rita.yaml:95`); `rita` has `GRANT ALL ON *.*` from any address, `investigator` has `SELECT ON *.*` with profile `rita_reader` (`readonly=2`, only `max_execution_time` constrained) and shares the main database's investigator password Secret (`rita/rita-users.xml`); the Investigator only sends fixed SQL there (`api_rita`, `server.py:1417-1430`) |
| Static files | Path resolved and confined to `STATIC_DIR`/`VENDOR_DIR` (`server.py:3201-3215`); also behind `authenticate` |
| Supply chain at pod start | goflow2 binary pinned by sha256 (`workers.yaml:72-90`) |

## Security Invariants

1. Except `/healthz` and the agent API, every route, static files included, passes `authenticate`
   first (`server.py:3127-3133`, `3178-3184`); with `REQUIRE_USER=1` no request without a valid user
   name is served.
2. When `AUTH_PROXY_SECRET` is set, no request without it is served on the user-header path.
3. The agent API is unreachable (404) without a configured token, and the agent token never opens the
   user API, nor the user header the agent API (`server.py:3129-3130`, `3158-3162`).
4. No value from a request is interpolated into SQL; values travel as typed parameters. Believed to hold,
   not traced through every query; encoded by `tests/test_labels.py` (`test_rule_values_are_parameters_not_sql`).
   Known exceptions today: a request's `limit`, coerced with `int()` and clamped, is written into
   `LIMIT {limit}` (`server.py:450`/`466`, `497`/`509`, `538`/`556`).
5. Nothing the Investigator runs for a user or the model writes to ClickHouse or calls a table function
   that reaches outside the database; `grafana` and `investigator` cannot raise `max_execution_time`
   past 300 s, `max_memory_usage` or `max_concurrent_queries_for_user` (`users.xml:17-28`). `readonly=2`
   lets them change other settings. These limits hold for the main database only: on RITA's
   ClickHouse, `investigator` can change every setting but `max_execution_time` (`rita/rita-users.xml`).
6. A user-entered LLM URL never connects to loopback, link-local, multicast, unspecified, reserved or
   `LLM_BLOCKED_NETS` addresses, including via DNS rebinding or redirects (`tests/test_llm_pinning.py`).
   LAN addresses are allowed for a LAN LLM. Known exceptions today: the README says the in-app check is
   what keeps users away from the node's IP, but it doesn't refuse it (open question 9). On a dual-stack
   cluster (whether any install is one is unverified), the automatic blocks and the default
   `LLM_BLOCKED_NETS` are IPv4 only (`server.py:85-86`, `98`, `102`), ULA `fc00::/7` isn't reserved
   and NAT64 `64:ff9b::/96` isn't unwrapped; the egress policy's `0.0.0.0/0` rule is IPv4 only too.
7. A saved API key is only ever sent to the origin it was saved for, and never returned to a browser
   except as a hint (its last 4 characters, or just `set` for keys under 12 characters) (`server.py:2025-2026`, `2038`).
8. Network-derived text, and text one user enters for others (label names and network names, whose
   patterns allow `<`, `>` and quotes, `server.py:1512-1514`), is never rendered as HTML or script
   without escaping, in the Investigator or in generated dashboards. Believed to hold, not traced
   through every render path. `tests/test_security.py` covers the generated dashboard tooltips only;
   the Investigator's rendering (`esc()` before `innerHTML` in `app.js`) is untested.
9. Error responses don't carry ClickHouse, Loki or LLM error bodies or stack traces to the client
   (`Handler.run`, `server.py:3113-3125`; `ch`, `server.py:234-237`), except the first line of a
   ClickHouse error for the model's own SQL (`server.py:2541-2547`). Known exceptions today (Low): an
   LLM provider's HTTP status and its error message, cut to 240 characters with the key scrubbed, reach
   the user (`llm_complete`, `server.py:2108-2125`; `Handler.run`, `3119-3120`), a small status/message
   oracle toward LAN hosts a user can point the LLM URL at. The agent API keeps these in the log
   (`server.py:3026-3028`). Also, `resolve_llm_url`'s errors say what a hostname resolves to, a DNS
   oracle for internal names (`server.py:1922`, `1930`).
10. Features that send data off the network are off by default (`INTEL_PROVIDER` falls back to `none`,
    `server.py:123-130`; `render_site.py` defaults `[intel]` to `none`, `scripts/render_site.py:221`;
    the example overlay picks `lists`, which stays on the network, `example/site.toml:68`; agent API
    off; no default LLM).
11. All pods run non-root with all capabilities dropped and no service-account token. Known exceptions
    today: the Investigator's `own-data` init container runs as root with `CHOWN`, `DAC_OVERRIDE` and
    `FOWNER` (`investigator.yaml:43-54`). Related: the CSP allows `style-src 'unsafe-inline'`
    (`server.py:3067`).

Tests that encode these: `tests/test_auth.py`, `tests/test_agent_api.py`, `tests/test_llm_pinning.py`,
`tests/test_ask.py` (`SqlTest`), `tests/test_chauth.py`, `tests/test_security.py`,
`tests/test_labels.py`.

## Reportable Findings and Severity Context

The severity lists below are the author's guidance derived from the code, not an owner decision.

A finding is real when an attacker in the "attacker-controlled inputs" list gains something they did
not already have. The most realistic remote attacker is someone who controls a domain name or other
text a device's traffic carries: they never sign in, but their text reaches the UI, dashboards and LLM.

- **Critical/High:** bypassing `authenticate`, the proxy secret or the agent token; reading traffic
  data, settings or API keys without signing in; script execution in the Investigator or a dashboard
  from network-derived text (from one user's labels or network names to another: see open question 7); SQL injection through filters, labels or the agent API; any write or
  out-of-database access by the `investigator`/`grafana` users or through Ask; SSRF from the LLM URL
  into the cluster or node; code execution in a worker from flow, DNS or log data; a saved API key
  sent to a host other than its own.
- **Medium:** CSRF on a POST route; a non-editor changing labels or network names when
  `LABEL_EDITORS` is set; the agent API returning rows, tool arguments or DB error text beyond what the
  model writes into its answer (the answer itself is read access by design); one user
  reading or changing another user's LLM settings; unbounded request or response handling that can
  exhaust the pod.
- **Low (proposed, pending owner):** information in logs readable only by cluster admins; issues
  needing a non-default, documented-as-unsafe setting.

Context that lowers severity: a deployment where the CNI doesn't enforce NetworkPolicy and no
`AUTH_PROXY_SECRET` is set is a documented misconfiguration (README "Security").

## Out of Scope, Exclusions, and Accepted Risk

Only what the owner has documented:
- Everything under "Scope" above: the auth proxy, cluster, router, third-party services, the demo setup
  (`REQUIRE_USER=0`, passwordless `default` on 127.0.0.1), and `investigator/vendor/` upstream bugs.
- An LLM misled by text in traffic or in an alert into a wrong answer or a wrong `assessment`: the
  documented worst case, since no tool writes or sends data except to the configured LLM (README "Ask"
  and "Agent API"; `server.py:2324-2331`). Findings that make a tool write or reach elsewhere remain in
  scope.
- With a cloud LLM, questions and query results leave the network; with `[intel] provider = "cytr"`,
  public IPs and DNS names go to cytr.io, from the cron job and from the browser (README "Threat
  intel", "Ask").
- API keys stored in plain text in `settings.json` (mode 0600) on the Investigator volume, so volume
  backups contain them (README "Security"; `server.py:1875-1882`).
- `LABEL_EDITORS` unset lets every signed-in user edit shared labels (README "Security").
- Whoever can sign in as `AGENT_LLM_USER` can repoint agent requests at another model (README "Agent
  API").
- `kubectl exec`/`port-forward` RBAC on the ClickHouse pod equals full database access (README
  "Security").

## Known Limitations and Compensating Controls

- Identity rests on the proxy header. Without `AUTH_PROXY_SECRET`, anything that can reach port 8080
  can claim any user; the only control is the NetworkPolicy, and the server logs a warning at start
  (`server.py:3257-3259`).
- `ask_sql_text`'s table-function deny-list is not exhaustive by design; the ClickHouse grants are the
  control. With `CH_USER=default` (demo only) that control is absent.
- Proposed, pending owner (conflicts with the Medium "unbounded request handling" line): load is
  bounded globally, not per user: `CH_MAX_CONCURRENT`/`LLM_MAX_CONCURRENT` semaphores
  (`server.py:75-76`), one Ask per user and one agent investigation at a time.
- Ingest API sources can be set to skip TLS verification (`verify_tls = false`, silently) or send a
  password over plain HTTP (logged as a warning) (`ingest.py:382-388`); redirects are never followed
  (`ingest.py:383-384`).
- The flow collector has no exporter allow-list: `flow2ch.py` stores whatever goflow2 decodes
  (whether that is accepted: open question 1).
- Proposed, pending owner: "What is it?" answers are cached by LLM URL, model and item, with no user or API-key part
  (`_explain_cache` key, `server.py:2304`): users with the same URL and model share answers.

## Open questions for the owner

1. Flow injection: the `flows` pod's hostPort UDP 2055 accepts records from any sender, and NetworkPolicy
   generally does not cover hostPorts. Is forged flow data (false traffic, hidden traffic) in scope, and
   should there be an exporter allow-list? Node reachability per install: unknown.
2. `investigator-ingress` admits every pod in the proxy's namespace. Without `AUTH_PROXY_SECRET`, is
   every pod there trusted to assert any user, or should the policy select the proxy pods only?
3. `investigator.yaml:1-8` says the Investigator trusts `X-authentik-username` and that the
   `investigator` ClickHouse user is password-less from any pod; `users.xml:58-66` and
   `server.py:65` say otherwise (password required; header configurable). Stale comment to fix?
4. The `rita-hourly` export only reads `netsight` but runs as `writer`, because an hour's export can
   outlast the readers' time cap (`rita.yaml:131-133`). Worth a dedicated read-only user with a longer
   cap instead?
5. RITA's ClickHouse is pinned to `24.1.6` (`rita.yaml:48`) while the main one runs 26.8 LTS. Is the
   older release still supported upstream, and are its CVEs in scope?
6. Workers, ClickHouse and RITA have no egress NetworkPolicy, and the `flows` pod's metrics port 8080 has
   no ingress policy. Accepted, or to be tightened?
7. Is more than one signed-in user a supported setup in which user-vs-user issues (another user's LLM
   settings, label editing) should be rated as above, or is a single trusted household assumed?
   Proposed, pending owner: every signed-in user sees all traffic data (no per-user isolation), so
   "user A can query data user B also sees" would not be a finding.
8. Is any install's auth proxy expected to face the internet? Unknown; it changes how reachable an
   authentication bypass is.
9. The README says the in-app LLM URL check keeps users away from the node's IP (kubelet, API server),
   which the egress policy allows, but the check doesn't refuse it. Should it (and should private ranges
   be refused unless allowed), or is a signed-in user reaching LAN HTTP services through it accepted?
